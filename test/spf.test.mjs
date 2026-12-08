import { test } from 'node:test';
import assert from 'node:assert/strict';
import { parseSpf, analyzeSpf, mergeSpf, recognizeSender, findSpfRecords, countIncludeLookups } from '../public/lib/spf.js';
import { mockResolver } from './helpers.mjs';

test('parseSpf: mechanisms, qualifiers and modifiers', () => {
  const p = parseSpf('v=spf1 ip4:192.0.2.0/24 ip6:2001:db8::/32 a mx:mail.example.com/24 -include:x.example ~all exp=explain.example');
  assert.equal(p.valid, true);
  const names = p.terms.map((t) => `${t.qualifier ?? ''}${t.name}`);
  assert.deepEqual(names, ['+ip4', '+ip6', '+a', '+mx', '-include', '~all', 'exp']);
  assert.equal(p.terms[1].value, '2001:db8::/32');
  assert.equal(p.terms[3].value, 'mail.example.com/24');
  assert.equal(p.terms[6].kind, 'modifier');
});

test('parseSpf: a/24 keeps the cidr', () => {
  const p = parseSpf('v=spf1 a/24 -all');
  assert.equal(p.terms[0].value, '/24');
});

test('parseSpf: rejects unknown mechanisms and non-SPF text', () => {
  assert.equal(parseSpf('v=spf1 foo:bar -all').valid, false);
  assert.equal(parseSpf('google-site-verification=abc').valid, false);
  assert.equal(parseSpf('v=spf1 redirect=a.example redirect=b.example').valid, false);
});

test('findSpfRecords: only v=spf1 strings', () => {
  assert.deepEqual(findSpfRecords(['v=spf1 -all', 'v=spf10', 'google-site-verification=x', 'V=SPF1 ~all']), ['v=spf1 -all', 'V=SPF1 ~all']);
});

test('recognizeSender: common include targets', () => {
  const map = {
    '_spf.google.com': 'google',
    '_spf.mx.cloudflare.net': 'cloudflare',
    'spf.protection.outlook.com': 'microsoft-365',
    'zohomail.com': 'zoho',
    'zohomail.eu': 'zoho',
    'sendgrid.net': 'sendgrid',
    'mailgun.org': 'mailgun',
    'amazonses.com': 'amazonses',
    'spf.smtp2go.com': 'smtp2go',
    'spf.brevo.com': 'brevo',
    'spf.sendinblue.com': 'brevo',
    'spf.mailjet.com': 'mailjet',
    'servers.mcsv.net': 'mailchimp',
    'spf.mandrillapp.com': 'mandrill',
    'spf.mtasv.net': 'postmark',
    'sparkpostmail.com': 'sparkpost',
    'mxroute.com': 'mxroute',
    'spf.messagingengine.com': 'fastmail',
    '_spf.protonmail.ch': 'proton',
    'spf.improvmx.com': 'improvmx',
    'spf.forwardemail.net': 'forwardemail',
    '_spf.purelymail.com': 'purelymail',
    'spf.migadu.com': 'migadu',
    'icloud.com': 'icloud',
    'spf.efwd.registrar-servers.com': 'namecheap-forwarding',
    '_spf.porkbun.com': 'porkbun-forwarding',
  };
  for (const [target, id] of Object.entries(map)) assert.equal(recognizeSender(target)?.id, id, target);
  assert.equal(recognizeSender('_spf.google.com.evil.net'), null);
});

test('analyzeSpf: missing record', async () => {
  const r = await analyzeSpf('example.com', mockResolver({ 'example.com': { TXT: ['hello'] } }));
  assert.equal(r.status, 'missing');
  assert.equal(r.record, null);
  assert.match(r.warnings[0], /No SPF record/);
});

test('analyzeSpf: multiple records is a permerror', async () => {
  const r = await analyzeSpf('example.com', mockResolver({ 'example.com': { TXT: ['v=spf1 -all', 'v=spf1 ~all'] } }));
  assert.equal(r.status, 'error');
  assert.match(r.errors.join(' '), /Found 2 SPF records/);
});

test('analyzeSpf: counts nested lookups and recognises senders', async () => {
  const zone = {
    'example.com': { TXT: ['v=spf1 a mx include:_spf.google.com include:relay.example ~all'] },
    '_spf.google.com': { TXT: ['v=spf1 ip4:74.125.0.0/16 ~all'] },
    'relay.example': { TXT: ['v=spf1 include:a.relay.example include:b.relay.example -all'] },
    'a.relay.example': { TXT: ['v=spf1 ip4:192.0.2.1 -all'] },
    'b.relay.example': { TXT: ['v=spf1 exists:%{i}.x.relay.example -all'] },
  };
  const r = await analyzeSpf('example.com', mockResolver(zone));
  // a, mx, include google, include relay, include a, include b, exists = 7
  assert.equal(r.lookups, 7);
  assert.equal(r.status, 'ok');
  assert.equal(r.allQualifier, '~');
  assert.equal(r.ownServers, true);
  assert.deepEqual(r.senders.map((s) => s.id), ['google']);
  assert.equal(r.senders[0].via, 'include:_spf.google.com');
  assert.equal(r.tree.terms[3].child.terms[0].child.domain, 'a.relay.example');
});

test('analyzeSpf: more than 10 lookups is an error', async () => {
  const zone = { 'example.com': { TXT: ['v=spf1 include:big.example -all'] }, 'big.example': { TXT: [`v=spf1 ${Array.from({ length: 11 }, (_, i) => `include:n${i}.example`).join(' ')} -all`] } };
  for (let i = 0; i < 11; i += 1) zone[`n${i}.example`] = { TXT: ['v=spf1 ip4:192.0.2.0/24 -all'] };
  const r = await analyzeSpf('example.com', mockResolver(zone));
  assert.equal(r.lookups, 12);
  assert.equal(r.status, 'error');
  assert.match(r.errors.join(' '), /12 DNS lookups; the limit is 10/);
});

test('analyzeSpf: 9-10 lookups warns', async () => {
  const zone = { 'example.com': { TXT: [`v=spf1 ${Array.from({ length: 9 }, (_, i) => `include:n${i}.example`).join(' ')} -all`] } };
  for (let i = 0; i < 9; i += 1) zone[`n${i}.example`] = { TXT: ['v=spf1 -all'] };
  const r = await analyzeSpf('example.com', mockResolver(zone));
  assert.equal(r.lookups, 9);
  assert.equal(r.status, 'ok');
  assert.match(r.warnings.join(' '), /9 of 10/);
});

test('analyzeSpf: +all, ?all and missing all', async () => {
  const plus = await analyzeSpf('a.example', mockResolver({ 'a.example': { TXT: ['v=spf1 +all'] } }));
  assert.equal(plus.allQualifier, '+');
  assert.match(plus.errors.join(' '), /\+all/);
  const neutral = await analyzeSpf('b.example', mockResolver({ 'b.example': { TXT: ['v=spf1 ip4:192.0.2.1 ?all'] } }));
  assert.match(neutral.warnings.join(' '), /\?all/);
  const none = await analyzeSpf('c.example', mockResolver({ 'c.example': { TXT: ['v=spf1 ip4:192.0.2.1'] } }));
  assert.equal(none.allQualifier, null);
  assert.match(none.warnings.join(' '), /No "all"/);
});

test('analyzeSpf: include target without SPF and void lookups', async () => {
  const zone = { 'example.com': { TXT: ['v=spf1 include:gone1.example include:gone2.example include:gone3.example ~all'] } };
  const r = await analyzeSpf('example.com', mockResolver(zone));
  assert.equal(r.voidLookups, 3);
  assert.match(r.errors.join(' '), /without an SPF record/);
  assert.match(r.errors.join(' '), /"void" lookups/);
});

test('analyzeSpf: loops are detected and do not hang', async () => {
  const zone = {
    'example.com': { TXT: ['v=spf1 include:loop.example ~all'] },
    'loop.example': { TXT: ['v=spf1 include:example.com ~all'] },
  };
  const r = await analyzeSpf('example.com', mockResolver(zone));
  assert.match(r.errors.join(' '), /loop/i);
});

test('analyzeSpf: same include twice in different branches is not a loop', async () => {
  const zone = {
    'example.com': { TXT: ['v=spf1 include:x.example include:y.example ~all'] },
    'x.example': { TXT: ['v=spf1 include:shared.example -all'] },
    'y.example': { TXT: ['v=spf1 include:shared.example -all'] },
    'shared.example': { TXT: ['v=spf1 ip4:192.0.2.1 -all'] },
  };
  const r = await analyzeSpf('example.com', mockResolver(zone));
  assert.equal(r.lookups, 4);
  assert.equal(r.errors.length, 0);
});

test('analyzeSpf: redirect followed; ignored when all is present', async () => {
  const zone = {
    'example.com': { TXT: ['v=spf1 redirect=_spf.google.com'] },
    '_spf.google.com': { TXT: ['v=spf1 ip4:74.125.0.0/16 ~all'] },
    'both.example': { TXT: ['v=spf1 -all redirect=_spf.google.com'] },
  };
  const r = await analyzeSpf('example.com', mockResolver(zone));
  assert.equal(r.lookups, 1);
  assert.equal(r.senders[0].id, 'google');
  assert.equal(r.warnings.length, 0);
  const both = await analyzeSpf('both.example', mockResolver(zone));
  assert.equal(both.lookups, 0);
  assert.match(both.warnings.join(' '), /ignored/);
});

test('analyzeSpf: DNS failure is reported', async () => {
  const r = await analyzeSpf('example.com', mockResolver({}, { fail: new Set(['example.com|TXT']) }));
  assert.equal(r.status, 'error');
  assert.match(r.errors[0], /Could not look up/);
});

test('analyzeSpf: failure on an include is a warning, not a crash', async () => {
  const zone = { 'example.com': { TXT: ['v=spf1 include:flaky.example ~all'] } };
  const r = await analyzeSpf('example.com', mockResolver(zone, { fail: new Set(['flaky.example']) }));
  assert.equal(r.lookups, 1);
  assert.match(r.warnings.join(' '), /Could not resolve "flaky.example"/);
});

test('countIncludeLookups: include itself plus nested', async () => {
  const zone = { 'relay.example': { TXT: ['v=spf1 include:a.example include:b.example -all'] }, 'a.example': { TXT: ['v=spf1 -all'] }, 'b.example': { TXT: ['v=spf1 -all'] } };
  assert.deepEqual(await countIncludeLookups('relay.example', mockResolver(zone)), { lookups: 3, ok: true });
});

test('mergeSpf: no existing record', () => {
  const m = mergeSpf(null, 'spf.smtp2go.com');
  assert.equal(m.record, 'v=spf1 include:spf.smtp2go.com ~all');
  assert.equal(m.changed, true);
  assert.equal(m.lookupsAfter, 1);
});

test('mergeSpf: inserts before all and keeps the existing qualifier', () => {
  const m = mergeSpf('v=spf1 include:_spf.mx.cloudflare.net -all', 'spf.brevo.com', { existingLookups: 1, includeLookups: 1 });
  assert.equal(m.record, 'v=spf1 include:_spf.mx.cloudflare.net include:spf.brevo.com -all');
  assert.equal(m.lookupsAfter, 2);
  assert.deepEqual(m.warnings, []);
});

test('mergeSpf: keeps ip4/ip6/a/mx mechanisms and inserts before modifiers', () => {
  const m = mergeSpf('v=spf1 ip4:192.0.2.1 ip6:2001:db8::1 a mx redirect=_spf.example.net', 'mailgun.org');
  assert.equal(m.record, 'v=spf1 ip4:192.0.2.1 ip6:2001:db8::1 a mx include:mailgun.org redirect=_spf.example.net');
});

test('mergeSpf: include already present is a no-op', () => {
  const m = mergeSpf('v=spf1 include:spf.smtp2go.com ~all', 'include:spf.smtp2go.com');
  assert.equal(m.changed, false);
  assert.match(m.warnings[0], /already/);
});

test('mergeSpf: warns about +all, ?all and lookup limit', () => {
  assert.match(mergeSpf('v=spf1 +all', 'x.example').warnings.join(' '), /\+all/);
  assert.equal(mergeSpf('v=spf1 +all', 'x.example').record, 'v=spf1 include:x.example +all');
  assert.match(mergeSpf('v=spf1 ?all', 'x.example').warnings.join(' '), /\?all/);
  const big = mergeSpf('v=spf1 include:a include:b include:c include:d include:e include:f include:g include:h ~all', 'x.example', { includeLookups: 3 });
  assert.equal(big.lookupsAfter, 11);
  assert.match(big.warnings.join(' '), /above the limit of 10/);
});

test('mergeSpf: record without all gets a hint but stays as-is', () => {
  const m = mergeSpf('v=spf1 ip4:192.0.2.1', 'x.example');
  assert.equal(m.record, 'v=spf1 ip4:192.0.2.1 include:x.example');
  assert.match(m.warnings.join(' '), /no "all"/);
});
