import { test } from 'node:test';
import assert from 'node:assert/strict';
import { classifyMxHost, classifyMx, MX_PROVIDERS } from '../public/lib/mx.js';

const CASES = [
  // host, expected provider id, expected category
  ['route1.mx.cloudflare.net', 'cloudflare-routing', 'forwarder'],
  ['route2.mx.cloudflare.net.', 'cloudflare-routing', 'forwarder'],
  ['route3.mx.cloudflare.net', 'cloudflare-routing', 'forwarder'],
  ['aspmx.l.google.com', 'google-workspace', 'workspace'],
  ['alt1.aspmx.l.google.com', 'google-workspace', 'workspace'],
  ['ALT4.ASPMX.L.GOOGLE.COM', 'google-workspace', 'workspace'],
  ['aspmx2.googlemail.com', 'google-workspace', 'workspace'],
  ['smtp.google.com', 'google-workspace', 'workspace'],
  ['gmail-smtp-in.l.google.com', 'gmail-consumer', 'mailbox'],
  ['contoso-com.mail.protection.outlook.com', 'microsoft-365', 'mailbox'],
  ['contoso-com.l-v1.mx.microsoft', 'microsoft-365', 'mailbox'],
  ['outlook-com.olc.protection.outlook.com', 'outlook-consumer', 'mailbox'],
  ['mx.zoho.com', 'zoho', 'mailbox'],
  ['mx2.zoho.eu', 'zoho', 'mailbox'],
  ['smtpin.zoho.com', 'zoho', 'mailbox'],
  ['in1-smtp.messagingengine.com', 'fastmail', 'mailbox'],
  ['mail.protonmail.ch', 'proton', 'mailbox'],
  ['mailsec.protonmail.ch', 'proton', 'mailbox'],
  ['mx01.mail.icloud.com', 'icloud', 'mailbox'],
  ['mx02.mail.icloud.com', 'icloud', 'mailbox'],
  ['mx1.improvmx.com', 'improvmx', 'forwarder'],
  ['mx2.improvmx.com', 'improvmx', 'forwarder'],
  ['mx1.forwardemail.net', 'forwardemail', 'forwarder'],
  ['eforward1.registrar-servers.com', 'namecheap-forwarding', 'forwarder'],
  ['eforward5.registrar-servers.com', 'namecheap-forwarding', 'forwarder'],
  ['mx1.privateemail.com', 'namecheap-private-email', 'mailbox'],
  ['mx1.jellyfish.systems', 'namecheap-private-email', 'mailbox'],
  ['fwd1.porkbun.com', 'porkbun-forwarding', 'forwarder'],
  ['fwd2.porkbun.com', 'porkbun-forwarding', 'forwarder'],
  ['mailstore1.secureserver.net', 'godaddy', 'mailbox'],
  ['mx1.mail.ovh.net', 'ovh', 'mailbox'],
  ['mx2.ovh.net', 'ovh', 'mailbox'],
  ['spool.mail.gandi.net', 'gandi', 'mailbox'],
  ['aspmx1.migadu.com', 'migadu', 'mailbox'],
  ['mailserver.purelymail.com', 'purelymail', 'mailbox'],
  ['mxext1.mailbox.org', 'mailbox-org', 'mailbox'],
  ['mx.yandex.net', 'yandex', 'mailbox'],
  ['mxa.mailgun.org', 'mailgun-inbound', 'forwarder'],
  ['mxb.eu.mailgun.org', 'mailgun-inbound', 'forwarder'],
  ['mx1.simplelogin.co', 'simplelogin', 'forwarder'],
  ['mx1.addy.io', 'addy', 'forwarder'],
  ['mail.anonaddy.me', 'addy', 'forwarder'],
  ['arrow.mxrouting.net', 'mxroute', 'mailbox'],
  ['mx1.titan.email', 'titan', 'mailbox'],
  ['mx1.hostinger.com', 'hostinger', 'mailbox'],
  ['mx00.ionos.com', 'ionos', 'mailbox'],
  ['mx00.kundenserver.de', 'ionos', 'mailbox'],
  ['mxint01.1and1.com', 'ionos', 'mailbox'],
  ['smtpin.rzone.de', 'strato', 'mailbox'],
  ['mta5.am0.yahoodns.net', 'yahoo', 'mailbox'],
  ['mx-aol.mail.gm0.yahoodns.net', 'yahoo', 'mailbox'],
  ['mxs.mail.ru', 'mailru', 'mailbox'],
  ['inbound-smtp.us-east-1.amazonaws.com', 'amazon-workmail', 'mailbox'],
  ['mx1.emailsrvr.com', 'rackspace', 'mailbox'],
  ['mxa.global.inbound.cf-emailsecurity.net', 'cloudflare-email-security', 'unknown'],
  ['eu-smtp-inbound-1.mimecast.com', 'mimecast', 'unknown'],
  ['mxa-00123.gslb.pphosted.com', 'proofpoint', 'unknown'],
];

for (const [host, id, category] of CASES) {
  test(`classifyMxHost: ${host} -> ${id}`, () => {
    const p = classifyMxHost(host, 'example.com');
    assert.equal(p.id, id);
    assert.equal(p.category, category);
  });
}

test('classifyMxHost: lookalikes are not matched', () => {
  assert.equal(classifyMxHost('route1.mx.cloudflare.net.evil.com').id, 'unknown');
  assert.equal(classifyMxHost('aspmx.l.google.com.attacker.io').id, 'unknown');
  assert.equal(classifyMxHost('notimprovmx.com').id, 'unknown');
});

test('classifyMxHost: own-domain MX is self-hosted, other hosts unknown', () => {
  assert.equal(classifyMxHost('mail.example.com', 'example.com').id, 'self-hosted');
  assert.equal(classifyMxHost('example.com', 'example.com').id, 'self-hosted');
  const u = classifyMxHost('mx.some-isp.net', 'example.com');
  assert.equal(u.id, 'unknown');
  assert.equal(u.category, 'unknown');
});

test('every provider has id, name, valid category and regex', () => {
  const ids = new Set();
  for (const p of MX_PROVIDERS) {
    assert.ok(p.id && p.name && p.re instanceof RegExp, p.id);
    assert.ok(['forwarder', 'workspace', 'mailbox', 'unknown'].includes(p.category), p.id);
    assert.ok(!ids.has(p.id), `duplicate ${p.id}`);
    ids.add(p.id);
  }
});

test('classifyMx: sorts by priority and picks primary', () => {
  const r = classifyMx(
    [
      { priority: 20, host: 'mx2.improvmx.com' },
      { priority: 10, host: 'mx1.improvmx.com.' },
    ],
    'example.com',
  );
  assert.equal(r.status, 'ok');
  assert.equal(r.primary.id, 'improvmx');
  assert.equal(r.category, 'forwarder');
  assert.equal(r.records[0].host, 'mx1.improvmx.com');
  assert.equal(r.mixed, false);
});

test('classifyMx: mixed providers flagged, lowest priority wins', () => {
  const r = classifyMx([
    { priority: 50, host: 'aspmx.l.google.com' },
    { priority: 5, host: 'route1.mx.cloudflare.net' },
  ]);
  assert.equal(r.mixed, true);
  assert.equal(r.primary.id, 'cloudflare-routing');
  assert.equal(r.providers.length, 2);
});

test('classifyMx: no MX and null MX', () => {
  assert.equal(classifyMx([]).status, 'no-mx');
  assert.equal(classifyMx([{ priority: 0, host: '' }]).status, 'null-mx');
  assert.equal(classifyMx([{ priority: 0, host: '.' }]).status, 'null-mx');
});
