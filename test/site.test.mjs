// Static checks on the shipped site files (no browser needed).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFile, readdir } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { DOH_ENDPOINTS, SITE_URL } from '../public/lib/config.js';

const root = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'public');
const read = (f) => readFile(path.join(root, f), 'utf8');

function decode(s) {
  return s
    .replace(/&ldquo;|&rdquo;/g, '"')
    .replace(/&amp;/g, '&')
    .replace(/&gt;/g, '>')
    .replace(/&lt;/g, '<')
    .replace(/&quot;/g, '"')
    .replace(/<[^>]+>/g, '')
    .replace(/\s+/g, ' ')
    .trim();
}

test('FAQ JSON-LD mirrors the visible FAQ (12-16 questions)', async () => {
  const html = await read('index.html');
  const ld = JSON.parse(html.match(/<script type="application\/ld\+json" id="faq-jsonld">([\s\S]*?)<\/script>/)[1]);
  const faqHtml = html.slice(html.indexOf('id="faq-list"'));
  const visible = [...faqHtml.matchAll(/<details><summary>([\s\S]*?)<\/summary><p>([\s\S]*?)<\/p><\/details>/g)].map((m) => ({ q: decode(m[1]), a: decode(m[2]) }));
  assert.ok(visible.length >= 12 && visible.length <= 16, `found ${visible.length}`);
  assert.equal(ld.mainEntity.length, visible.length);
  ld.mainEntity.forEach((e, i) => {
    assert.equal(e.name, visible[i].q, `question ${i + 1}`);
    assert.equal(e.acceptedAnswer.text, visible[i].a, `answer ${i + 1}`);
  });
});

test('index.html: SEO basics present', async () => {
  const html = await read('index.html');
  assert.equal((html.match(/<h1[\s>]/g) || []).length, 1);
  assert.match(html, /<meta name="description" content="[^"]{80,170}">/);
  assert.ok(html.includes(`<link rel="canonical" href="${SITE_URL}">`));
  for (const p of ['og:title', 'og:description', 'og:image', 'twitter:card']) assert.ok(html.includes(p), p);
  assert.ok(html.includes('"@type": "WebApplication"'));
  assert.ok(html.includes('https://support.google.com/mail/answer/17101213'));
  assert.ok(html.includes('Not affiliated with Google.'));
});

test('no third-party scripts, styles, fonts or analytics', async () => {
  const html = await read('index.html');
  assert.doesNotMatch(html, /<script[^>]+src="https?:/);
  assert.doesNotMatch(html, /<link[^>]+rel="stylesheet"[^>]+href="https?:/);
  assert.doesNotMatch(html, /fonts\.googleapis|googletagmanager|google-analytics|plausible|cloudflareinsights/);
  const css = await read('styles.css');
  assert.doesNotMatch(css, /@import|url\(\s*["']?https?:/);
});

test('_headers: strict CSP allowing only the two DoH hosts', async () => {
  const h = await read('_headers');
  const csp = h.match(/Content-Security-Policy: (.*)/)[1];
  assert.match(csp, /default-src 'none'/);
  assert.match(csp, /script-src 'self'(;|$)/);
  assert.match(csp, /frame-ancestors 'none'/);
  const connect = csp.match(/connect-src ([^;]*)/)[1].trim().split(/\s+/).sort();
  assert.deepEqual(connect, DOH_ENDPOINTS.map((e) => new URL(e.url).origin).sort());
  for (const k of ['X-Content-Type-Options: nosniff', 'Referrer-Policy: no-referrer', 'X-Frame-Options: DENY', 'Permissions-Policy:']) assert.ok(h.includes(k), k);
});

test('robots.txt and sitemap.xml point at the canonical URL', async () => {
  assert.ok((await read('robots.txt')).includes(`${SITE_URL}sitemap.xml`));
  assert.ok((await read('sitemap.xml')).includes(`<loc>${SITE_URL}</loc>`));
});

test('lib modules are DOM-free (reusable from Node)', async () => {
  for (const f of await readdir(path.join(root, 'lib'))) {
    const src = await read(`lib/${f}`);
    assert.doesNotMatch(src, /\b(document|window|localStorage|navigator)\./, f);
  }
});

test('app.js never injects HTML strings', async () => {
  const src = (await read('app.js')).replace(/^\s*\/\/.*$/gm, '');
  assert.doesNotMatch(src, /innerHTML|outerHTML|insertAdjacentHTML|document\.write/);
});
