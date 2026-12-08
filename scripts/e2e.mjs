#!/usr/bin/env node
// Browser end-to-end check with Playwright (headless Chromium) against the
// local server (scripts/serve.mjs, which applies public/_headers incl. CSP).
// Requires Playwright, e.g.: NODE_PATH=/path/to/node_modules node scripts/e2e.mjs
//
// Verifies: zero console errors / CSP violations, checks run through the UI,
// self-check refines the verdict, ?d= auto-runs, keyboard submit works,
// and writes screenshots to docs/screenshots/.

import { createRequire } from 'node:module';
import { spawn } from 'node:child_process';
import { mkdir } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import assert from 'node:assert/strict';

const require = createRequire(import.meta.url);
const { chromium } = require('playwright');

const root = path.dirname(path.dirname(fileURLToPath(import.meta.url)));
const shots = path.join(root, 'docs/screenshots');
await mkdir(shots, { recursive: true });
const PORT = 8791;
const BASE = `http://localhost:${PORT}/`;

const server = spawn(process.execPath, [path.join(root, 'scripts/serve.mjs'), String(PORT)], { stdio: ['ignore', 'pipe', 'inherit'] });
await new Promise((resolve) => server.stdout.once('data', resolve));

const browser = await chromium.launch();
const problems = [];
let failures = 0;

// Full-page screenshots repeat the sticky header mid-page; hide it via CSSOM
// (allowed under the CSP) while capturing.
async function fullShot(page, file) {
  await page.evaluate(() => {
    document.querySelector('.site-header').style.position = 'static';
  });
  await page.screenshot({ path: path.join(shots, file), fullPage: true });
  await page.evaluate(() => {
    document.querySelector('.site-header').style.position = '';
  });
}

function watch(page, label) {
  page.on('console', (msg) => {
    if (msg.type() === 'error' || msg.type() === 'warning') problems.push(`[${label}] console.${msg.type()}: ${msg.text()}`);
  });
  page.on('pageerror', (err) => problems.push(`[${label}] pageerror: ${err.message}`));
  page.on('requestfailed', (req) => problems.push(`[${label}] request failed: ${req.url()} ${req.failure()?.errorText}`));
}

async function runCheck(page, value) {
  await page.fill('#q', value);
  await page.click('#check-btn');
  await page.waitForSelector('#verdict-card', { timeout: 30000 });
  await page.waitForFunction(() => document.querySelector('#status')?.textContent.startsWith('Done'), null, { timeout: 30000 });
  return (await page.textContent('#verdict-card .verdict-badge')).trim();
}

async function step(name, fn) {
  try {
    await fn();
    console.log(`PASS ${name}`);
  } catch (err) {
    failures += 1;
    console.log(`FAIL ${name}: ${err.message}`);
  }
}

try {
  // Desktop, light
  const desktop = await browser.newPage({ viewport: { width: 1280, height: 900 }, colorScheme: 'light' });
  watch(desktop, 'desktop');

  await step('page loads with title, H1 and JSON-LD', async () => {
    const resp = await desktop.goto(BASE, { waitUntil: 'networkidle' });
    assert.equal(resp.status(), 200);
    assert.ok(resp.headers()['content-security-policy']?.includes("connect-src https://cloudflare-dns.com https://dns.google"));
    assert.match(await desktop.title(), /Gmail Send-As 2027 Checker/);
    assert.equal(await desktop.locator('h1').count(), 1);
    const ld = await desktop.$$eval('script[type="application/ld+json"]', (els) => els.map((e) => JSON.parse(e.textContent)['@type']));
    assert.deepEqual(ld.sort(), ['FAQPage', 'WebApplication']);
  });
  await desktop.screenshot({ path: path.join(shots, 'desktop-1280-home.png'), fullPage: false });

  await step('invalid input shows an accessible error', async () => {
    await desktop.fill('#q', 'not a domain');
    await desktop.press('#q', 'Enter');
    assert.equal(await desktop.getAttribute('#q', 'aria-invalid'), 'true');
    assert.ok((await desktop.textContent('#q-error')).length > 5);
  });

  await step('Cloudflare Email Routing domain -> VERY LIKELY AFFECTED', async () => {
    const v = await runCheck(desktop, 'hello@sindresorhus.com');
    assert.equal(v, 'VERY LIKELY AFFECTED');
    assert.match(await desktop.textContent('#results-body'), /Cloudflare Email Routing/);
    assert.match(await desktop.textContent('#results-body'), /Cloudflare Email Service/);
    assert.match(desktop.url(), /\?d=sindresorhus\.com$/);
    assert.ok(!desktop.url().includes('hello'), 'local part must not leak into the URL');
  });
  await fullShot(desktop, 'desktop-1280-cloudflare-routing.png');

  await step('self-check "No/No" refines to NOT AFFECTED and keeps focus', async () => {
    await desktop.check('input[name="q-sendInGmail"][value="no"]');
    await desktop.check('input[name="q-pullIntoGmail"][value="no"]');
    assert.match(await desktop.textContent('#verdict-card .verdict-badge'), /^NOT AFFECTED/);
    const focused = await desktop.evaluate(() => `${document.activeElement?.name}|${document.activeElement?.value}`);
    assert.equal(focused, 'q-pullIntoGmail|no');
    await desktop.click('text=Clear answers');
    assert.equal((await desktop.textContent('#verdict-card .verdict-badge')).trim(), 'VERY LIKELY AFFECTED');
  });

  await step('Fastmail domain -> POSSIBLY AFFECTED', async () => {
    const v = await runCheck(desktop, 'fastmail.com');
    assert.equal(v, 'POSSIBLY AFFECTED');
  });

  await step('Google Workspace domain -> NOT AFFECTED (Google Workspace)', async () => {
    const v = await runCheck(desktop, 'google.com');
    assert.equal(v, 'NOT AFFECTED (Google Workspace)');
  });

  await step('report copy/preview contains Markdown', async () => {
    const md = await desktop.textContent('.md-preview');
    assert.match(md, /^# Gmail Send-As 2027 check: google\.com/);
  });

  // Mobile, ?d= auto-run, keyboard
  const mobile = await browser.newPage({ viewport: { width: 390, height: 844 }, deviceScaleFactor: 1, isMobile: true, hasTouch: true, colorScheme: 'light' });
  watch(mobile, 'mobile');
  await step('?d= auto-runs on mobile (ImprovMX forwarder)', async () => {
    await mobile.goto(`${BASE}?d=leerob.io`, { waitUntil: 'domcontentloaded' });
    await mobile.waitForFunction(() => document.querySelector('#status')?.textContent.startsWith('Done'), null, { timeout: 30000 });
    assert.equal((await mobile.textContent('#verdict-card .verdict-badge')).trim(), 'VERY LIKELY AFFECTED');
    const overflow = await mobile.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
    assert.ok(overflow <= 0, `horizontal overflow ${overflow}px`);
  });
  await fullShot(mobile, 'mobile-390-improvmx.png');
  await mobile.goto(BASE, { waitUntil: 'networkidle' });
  await mobile.screenshot({ path: path.join(shots, 'mobile-390-home.png'), fullPage: false });

  // Dark mode + keyboard only
  const dark = await browser.newPage({ viewport: { width: 1280, height: 900 }, colorScheme: 'dark' });
  watch(dark, 'dark');
  await step('keyboard-only check in dark mode', async () => {
    await dark.goto(BASE, { waitUntil: 'networkidle' });
    await dark.keyboard.press('Tab'); // skip link
    assert.equal(await dark.evaluate(() => document.activeElement.className), 'skip-link');
    await dark.focus('#q');
    await dark.keyboard.type('proton.me');
    await dark.keyboard.press('Enter');
    await dark.waitForFunction(() => document.querySelector('#status')?.textContent.startsWith('Done'), null, { timeout: 30000 });
    assert.equal((await dark.textContent('#verdict-card .verdict-badge')).trim(), 'POSSIBLY AFFECTED');
    assert.equal(await dark.evaluate(() => document.activeElement.id), 'results-title');
  });
  await dark.screenshot({ path: path.join(shots, 'desktop-1280-dark-proton.png'), fullPage: false });

  await step('no console errors, page errors or CSP violations', async () => {
    assert.deepEqual(problems, []);
  });
} finally {
  await browser.close();
  server.kill();
}

if (problems.length) console.log(problems.join('\n'));
console.log(failures ? `${failures} step(s) failed` : 'All browser checks passed.');
process.exit(failures ? 1 : 0);
