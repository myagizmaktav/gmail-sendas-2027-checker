import { test } from 'node:test';
import assert from 'node:assert/strict';
import { DKIM_SELECTORS, selectorProvider, providerFromCname, probeDkim, estimateRsaBits, isDkimRecord, parseDkim } from '../public/lib/dkim.js';
import { parseDmarc, evaluateDmarc, analyzeDmarc } from '../public/lib/dmarc.js';
import { mockResolver } from './helpers.mjs';

const KEY2048 = 'MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA' + 'A'.repeat(348) + 'IDAQAB';
const KEY1024 = 'MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQC' + 'A'.repeat(170) + 'IDAQAB';

test('DKIM selector list: reasonable size, unique, all labelled', () => {
  assert.ok(DKIM_SELECTORS.length >= 20 && DKIM_SELECTORS.length <= 30);
  const names = DKIM_SELECTORS.map((s) => s.selector);
  assert.equal(new Set(names).size, names.length);
  for (const s of DKIM_SELECTORS) assert.ok(s.provider, s.selector);
});

test('selectorProvider: maps selectors to providers', () => {
  const expected = {
    google: 'Google Workspace',
    selector1: 'Microsoft 365',
    selector2: 'Microsoft 365',
    'cf2024-1': 'Cloudflare Email Routing',
    fm1: 'Fastmail',
    protonmail: 'Proton Mail',
    sig1: 'iCloud+ custom domain',
    x: 'MXRoute',
    s1: 'SendGrid',
    mandrill: 'Mailchimp Transactional (Mandrill)',
    brevo1: 'Brevo',
    key1: 'Migadu',
  };
  for (const [sel, prov] of Object.entries(expected)) assert.equal(selectorProvider(sel), prov, sel);
  assert.equal(selectorProvider('nope'), null);
});

test('providerFromCname: CNAME targets reveal the signer', () => {
  assert.equal(providerFromCname('fm1.example.com.dkim.fmhosted.com.'), 'Fastmail');
  assert.equal(providerFromCname('selector1-example-com._domainkey.example.onmicrosoft.com'), 'Microsoft 365');
  assert.equal(providerFromCname('dkim._domainkey.simplelogin.co'), 'SimpleLogin');
  assert.equal(providerFromCname('b1.example-com.dkim.brevo.com'), 'Brevo');
  assert.equal(providerFromCname('random.host.example'), null);
});

test('estimateRsaBits and record helpers', () => {
  assert.equal(estimateRsaBits(KEY2048), 2048);
  assert.equal(estimateRsaBits(KEY1024), 1024);
  assert.equal(estimateRsaBits(''), null);
  assert.ok(isDkimRecord('v=DKIM1; k=rsa; p=abc'));
  assert.ok(isDkimRecord('k=rsa; p=abc'));
  assert.ok(!isDkimRecord('v=spf1 -all'));
  assert.deepEqual(parseDkim('v=DKIM1; k=rsa; p=ab cd'), { v: 'DKIM1', k: 'rsa', p: 'abcd' });
});

test('probeDkim: finds selectors, uses CNAME hints, flags weak/revoked keys', async () => {
  const zone = {
    'fm1._domainkey.example.com': { CNAME: 'fm1.example.com.dkim.fmhosted.com' },
    'fm1.example.com.dkim.fmhosted.com': { TXT: [`v=DKIM1; k=rsa; p=${KEY2048}`] },
    'dkim._domainkey.example.com': { CNAME: 'dkim._domainkey.simplelogin.co' },
    'dkim._domainkey.simplelogin.co': { TXT: [`v=DKIM1; k=rsa; p=${KEY1024}`] },
    'google._domainkey.example.com': { TXT: ['v=DKIM1; p='] },
  };
  const r = await probeDkim('example.com', mockResolver(zone), undefined, { canary: 'canary-test' });
  assert.equal(r.checked, DKIM_SELECTORS.length);
  assert.deepEqual(r.found.map((f) => f.selector).sort(), ['dkim', 'fm1']);
  const dkim = r.found.find((f) => f.selector === 'dkim');
  assert.equal(dkim.provider, 'SimpleLogin');
  assert.equal(dkim.bits, 1024);
  assert.deepEqual(r.revoked, ['google']);
  assert.match(r.warnings.join(' '), /1024-bit/);
  assert.match(r.note, /does not prove DKIM is missing/);
});

test('probeDkim: wildcard *._domainkey record is not mistaken for real selectors', async () => {
  // Simulate a wildcard: every selector (and the canary) answers the same.
  const zone = {};
  for (const { selector } of DKIM_SELECTORS) zone[`${selector}._domainkey.example.com`] = { TXT: ['v=DKIM1; p='] };
  zone['canary-test._domainkey.example.com'] = { TXT: ['v=DKIM1; p='] };
  zone['cf2024-1._domainkey.example.com'] = { TXT: [`v=DKIM1; h=sha256; k=rsa; p=${KEY2048}`] };
  const r = await probeDkim('example.com', mockResolver(zone), undefined, { canary: 'canary-test' });
  assert.deepEqual(r.found.map((f) => f.selector), ['cf2024-1']);
  assert.equal(r.wildcard.revokesAll, true);
  assert.deepEqual(r.revoked, []);
});

test('probeDkim: counts failed lookups', async () => {
  const fail = new Set(DKIM_SELECTORS.slice(0, 3).map((s) => `${s.selector}._domainkey.example.com|TXT`));
  const r = await probeDkim('example.com', mockResolver({}, { fail }), undefined, { canary: 'c' });
  assert.equal(r.failed, 3);
  assert.equal(r.found.length, 0);
});

test('parseDmarc: tags', () => {
  assert.deepEqual(parseDmarc('v=DMARC1; p=reject; sp=none; rua=mailto:a@x.example,mailto:b@y.example'), {
    v: 'DMARC1',
    p: 'reject',
    sp: 'none',
    rua: 'mailto:a@x.example,mailto:b@y.example',
  });
});

test('evaluateDmarc: missing, none, reject, invalid, multiple', async () => {
  const missing = await analyzeDmarc('example.com', mockResolver({}));
  assert.equal(missing.status, 'missing');
  assert.match(missing.warnings[0], /February 2024/);

  const none = await analyzeDmarc('example.com', mockResolver({ '_dmarc.example.com': { TXT: ['v=DMARC1; p=none'] } }));
  assert.equal(none.policy, 'none');
  assert.match(none.warnings.join(' '), /monitoring only/);
  assert.match(none.warnings.join(' '), /No "rua="/);

  const reject = await analyzeDmarc('example.com', mockResolver({ '_dmarc.example.com': { TXT: ['v=DMARC1; p=reject; sp=quarantine; pct=50; rua=mailto:r@example.com'] } }));
  assert.equal(reject.status, 'ok');
  assert.equal(reject.policy, 'reject');
  assert.equal(reject.subdomainPolicy, 'quarantine');
  assert.deepEqual(reject.rua, ['mailto:r@example.com']);
  assert.match(reject.warnings.join(' '), /pct=50/);

  const bad = await analyzeDmarc('example.com', mockResolver({ '_dmarc.example.com': { TXT: ['v=DMARC1; p=block'] } }));
  assert.equal(bad.status, 'error');

  const two = await analyzeDmarc('example.com', mockResolver({ '_dmarc.example.com': { TXT: ['v=DMARC1; p=none', 'v=DMARC1; p=reject'] } }));
  assert.match(two.errors.join(' '), /More than one/);

  assert.equal(evaluateDmarc({ status: 'ERROR', error: 'x', answers: [] }).status, 'error');
});
