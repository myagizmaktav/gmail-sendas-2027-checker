import { test } from 'node:test';
import assert from 'node:assert/strict';
import { parseInput, normalizeDomain } from '../public/lib/domain.js';
import { normalizeTxt, parseDohJson, createResolver, mxRecords, txtRecords, cnameTargets } from '../public/lib/dns.js';
import { jsonResponse } from './helpers.mjs';

test('parseInput: email, domain, mailto, URL, display name', () => {
  assert.deepEqual(parseInput('Jane@Example.COM'), { ok: true, domain: 'example.com', email: 'Jane@example.com', kind: 'custom' });
  assert.equal(parseInput('example.com').domain, 'example.com');
  assert.equal(parseInput('  @example.com ').domain, 'example.com');
  assert.equal(parseInput('mailto:me@example.org').email, 'me@example.org');
  assert.equal(parseInput('https://www.example.net/path?x=1').domain, 'example.net');
  assert.equal(parseInput('Jane Doe <jane@example.io>').domain, 'example.io');
  assert.equal(parseInput('example.com.').domain, 'example.com');
  assert.equal(parseInput('mail.example.co.uk').domain, 'mail.example.co.uk');
});

test('parseInput: kinds', () => {
  assert.equal(parseInput('a@gmail.com').kind, 'gmail');
  assert.equal(parseInput('a@googlemail.com').kind, 'gmail');
  assert.equal(parseInput('a@hotmail.com').kind, 'consumer');
  assert.equal(parseInput('a@yahoo.com').kind, 'consumer');
  assert.equal(parseInput('a@mydomain.dev').kind, 'custom');
});

test('parseInput: rejects garbage', () => {
  for (const bad of ['', '   ', 'localhost', 'not a domain', 'a@b', '1.2.3.4', 'exa_mple.com', '-bad.com', 'x'.repeat(64) + '.com']) {
    assert.equal(parseInput(bad).ok, false, bad);
  }
});

test('normalizeDomain: IDN to punycode', () => {
  assert.equal(normalizeDomain('bücher.de'), 'xn--bcher-kva.de');
  assert.equal(normalizeDomain('EXAMPLE.com'), 'example.com');
});

test('normalizeTxt: Cloudflare quoted and split strings are joined without spaces', () => {
  assert.equal(normalizeTxt('"v=spf1 ip4:1.2.3.0/24 i" "p4:5.6.7.0/24 -all"'), 'v=spf1 ip4:1.2.3.0/24 ip4:5.6.7.0/24 -all');
  assert.equal(normalizeTxt('"v=spf1 -all"'), 'v=spf1 -all');
  assert.equal(normalizeTxt('"a \\"quoted\\" word"'), 'a "quoted" word');
  assert.equal(normalizeTxt('"semi\\059colon"'), 'semi;colon');
});

test('normalizeTxt: Google unquoted data passes through', () => {
  assert.equal(normalizeTxt('v=spf1 include:_spf.google.com ~all'), 'v=spf1 include:_spf.google.com ~all');
});

test('parseDohJson: maps types, rcode and strips trailing dots', () => {
  const r = parseDohJson(
    {
      Status: 0,
      Answer: [
        { name: 'x.example.', type: 5, TTL: 60, data: 'y.example.' },
        { name: 'y.example.', type: 16, TTL: 60, data: '"v=DKIM1; p=abc"' },
      ],
    },
    'x.example',
    'TXT',
    'cloudflare',
  );
  assert.equal(r.status, 'NOERROR');
  assert.deepEqual(txtRecords(r), ['v=DKIM1; p=abc']);
  assert.deepEqual(cnameTargets(r), ['y.example']);
  assert.equal(parseDohJson({ Status: 3 }, 'n', 'MX', 'g').status, 'NXDOMAIN');
});

test('mxRecords: parses, sorts and handles null MX', () => {
  const r = parseDohJson(
    {
      Status: 0,
      Answer: [
        { name: 'e.', type: 15, TTL: 1, data: '20 b.mx.example.' },
        { name: 'e.', type: 15, TTL: 1, data: '10 a.mx.example.' },
      ],
    },
    'e',
    'MX',
    'x',
  );
  assert.deepEqual(mxRecords(r), [
    { priority: 10, host: 'a.mx.example' },
    { priority: 20, host: 'b.mx.example' },
  ]);
  const nullMx = parseDohJson({ Status: 0, Answer: [{ name: 'e.', type: 15, TTL: 1, data: '0 .' }] }, 'e', 'MX', 'x');
  assert.deepEqual(mxRecords(nullMx), [{ priority: 0, host: '' }]);
});

test('createResolver: uses primary, sends accept header, caches', async () => {
  const seen = [];
  const fetchImpl = async (url, init) => {
    seen.push({ url, init });
    return jsonResponse({ Status: 0, Answer: [{ name: 'example.com.', type: 15, TTL: 1, data: '10 mx.example.com.' }] });
  };
  const r = createResolver({ fetchImpl });
  const a = await r.query('example.com', 'MX');
  const b = await r.query('EXAMPLE.com.', 'MX');
  assert.equal(a, b);
  assert.equal(seen.length, 1);
  assert.match(seen[0].url, /^https:\/\/cloudflare-dns\.com\/dns-query\?name=example\.com&type=MX$/);
  assert.equal(seen[0].init.headers.accept, 'application/dns-json');
  assert.equal(a.resolver, 'cloudflare');
});

test('createResolver: falls back on network error and on SERVFAIL', async () => {
  let n = 0;
  const fetchImpl = async (url) => {
    n += 1;
    if (url.startsWith('https://cloudflare-dns.com')) {
      if (url.includes('neterr')) throw new TypeError('Failed to fetch');
      return jsonResponse({ Status: 2 });
    }
    return jsonResponse({ Status: 0, Answer: [] });
  };
  const r = createResolver({ fetchImpl });
  const a = await r.query('neterr.example', 'TXT');
  assert.equal(a.resolver, 'google');
  const b = await r.query('servfail.example', 'TXT');
  assert.equal(b.resolver, 'google');
  assert.equal(n, 4);
});

test('createResolver: times out and reports ERROR when every endpoint fails', async () => {
  const fetchImpl = (url, init) =>
    new Promise((resolve, reject) => {
      init.signal?.addEventListener('abort', () => reject(new Error('aborted')));
    });
  const r = createResolver({ fetchImpl, timeoutMs: 30 });
  const res = await r.query('slow.example', 'MX');
  assert.equal(res.status, 'ERROR');
  assert.match(res.error, /timeout/);
});

test('createResolver: HTTP errors fall through', async () => {
  const fetchImpl = async () => jsonResponse({}, 503);
  const res = await createResolver({ fetchImpl }).query('x.example', 'MX');
  assert.equal(res.status, 'ERROR');
  assert.match(res.error, /HTTP 503/);
});
