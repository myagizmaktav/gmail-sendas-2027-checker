import { test } from 'node:test';
import assert from 'node:assert/strict';
import { baseVerdict, computeVerdict, LEVELS } from '../public/lib/verdict.js';
import { buildPlan, detectScenario, rankRelays } from '../public/lib/plan.js';
import { runAudit, evaluate } from '../public/lib/audit.js';
import { toMarkdown } from '../public/lib/report.js';
import { mockResolver } from './helpers.mjs';

const ZONE = {
  // Classic Cloudflare Email Routing + Gmail "Send mail as" via smtp.gmail.com
  'cf-fwd.example': {
    MX: ['13 route1.mx.cloudflare.net.', '86 route2.mx.cloudflare.net.', '24 route3.mx.cloudflare.net.'],
    TXT: ['v=spf1 include:_spf.mx.cloudflare.net include:_spf.google.com ~all'],
    NS: ['ada.ns.cloudflare.com.', 'bob.ns.cloudflare.com.'],
  },
  '_spf.mx.cloudflare.net': { TXT: ['v=spf1 ip4:104.30.0.0/19 ~all'] },
  '_spf.google.com': { TXT: ['v=spf1 ip4:74.125.0.0/16 ~all'] },
  'cf2024-1._domainkey.cf-fwd.example': { TXT: ['v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAxyz'] },
  // ImprovMX forwarder, no SPF, no DMARC
  'improv.example': { MX: ['10 mx1.improvmx.com.', '20 mx2.improvmx.com.'] },
  // Google Workspace
  'ws.example': { MX: ['1 smtp.google.com.'], TXT: ['v=spf1 include:_spf.google.com ~all'] },
  '_dmarc.ws.example': { TXT: ['v=DMARC1; p=reject; rua=mailto:d@ws.example'] },
  // Fastmail mailbox
  'fm.example': { MX: ['10 in1-smtp.messagingengine.com.', '20 in2-smtp.messagingengine.com.'], TXT: ['v=spf1 include:spf.messagingengine.com ?all'] },
  'spf.messagingengine.com': { TXT: ['v=spf1 ip4:103.168.172.128/27 -all'] },
  // Hosting mailbox on own domain, SPF via Gmail -> very likely
  'host.example': { MX: ['10 mail.host.example.'], TXT: ['v=spf1 a mx include:_spf.google.com ~all'] },
  // Domain without MX
  'nomx.example': { TXT: ['v=spf1 -all'] },
  // Null MX
  'nullmx.example': { MX: ['0 .'] },
  // Gateway in front of Google Workspace
  'gw.example': { MX: ['10 mxa.global.inbound.cf-emailsecurity.net.'], TXT: ['v=spf1 include:_spf.google.com -all'] },
  // Relay include targets (used for lookup estimates)
  'spf.smtp2go.com': { TXT: ['v=spf1 ip4:192.0.2.0/24 -all'] },
  'spf.brevo.com': { TXT: ['v=spf1 ip4:192.0.2.0/24 -all'] },
  'amazonses.com': { TXT: ['v=spf1 ip4:192.0.2.0/24 -all'] },
  'mailgun.org': { TXT: ['v=spf1 include:_spf.mailgun.org include:_spf.eu.mailgun.org -all'] },
  '_spf.mailgun.org': { TXT: ['v=spf1 ip4:192.0.2.0/24 -all'] },
  '_spf.eu.mailgun.org': { TXT: ['v=spf1 ip4:192.0.2.0/24 -all'] },
  'mxroute.com': { TXT: ['v=spf1 ip4:192.0.2.0/24 -all'] },
  '_spf.purelymail.com': { TXT: ['v=spf1 ip4:192.0.2.0/24 -all'] },
};

async function audit(input) {
  const a = await runAudit(input, mockResolver(ZONE), { now: () => 0 });
  assert.equal(a.ok, true, a.error);
  return a;
}

test('runAudit: invalid input returns an error, no DNS', async () => {
  const r = mockResolver(ZONE);
  const a = await runAudit('not a domain', r);
  assert.equal(a.ok, false);
  assert.equal(r.calls.length, 0);
});

test('verdict: Cloudflare Email Routing + _spf.google.com = VERY LIKELY AFFECTED', async () => {
  const a = await audit('me@cf-fwd.example');
  assert.equal(a.mx.primary.id, 'cloudflare-routing');
  assert.equal(a.mx.records[0].host, 'route1.mx.cloudflare.net');
  assert.equal(a.onCloudflareDns, true);
  const v = computeVerdict(a);
  assert.equal(v.level, LEVELS.VERY_LIKELY);
  assert.equal(v.label, 'VERY LIKELY AFFECTED');
  assert.match(v.reasons.join(' '), /Cloudflare Email Routing/);
  assert.match(v.reasons.join(' '), /_spf\.google\.com/);
});

test('verdict: forwarder without SPF is still VERY LIKELY AFFECTED', async () => {
  const v = computeVerdict(await audit('improv.example'));
  assert.equal(v.level, LEVELS.VERY_LIKELY);
});

test('verdict: Google Workspace = NOT AFFECTED (Google Workspace)', async () => {
  const v = computeVerdict(await audit('ws.example'));
  assert.equal(v.level, LEVELS.NOT_AFFECTED);
  assert.equal(v.label, 'NOT AFFECTED (Google Workspace)');
});

test('verdict: gmail.com address = NOT AFFECTED and answers do not change it', async () => {
  const a = await runAudit('someone@gmail.com', mockResolver({ 'gmail.com': { MX: ['5 gmail-smtp-in.l.google.com.'] } }));
  const v = computeVerdict(a, { sendInGmail: 'yes', pullIntoGmail: 'yes' });
  assert.equal(v.level, LEVELS.NOT_AFFECTED);
  assert.match(v.label, /Gmail address/);
});

test('verdict: own mailbox provider = POSSIBLY AFFECTED', async () => {
  const v = computeVerdict(await audit('fm.example'));
  assert.equal(v.level, LEVELS.POSSIBLY);
  assert.match(v.reasons.join(' '), /Fastmail/);
});

test('verdict: hosting mailbox whose SPF authorises Google = VERY LIKELY AFFECTED', async () => {
  const a = await audit('host.example');
  assert.equal(a.mx.primary.id, 'self-hosted');
  assert.equal(computeVerdict(a).level, LEVELS.VERY_LIKELY);
});

test('verdict: gateway in front of Google = POSSIBLY with a Workspace hint', async () => {
  const v = computeVerdict(await audit('gw.example'));
  assert.equal(v.level, LEVELS.POSSIBLY);
  assert.match(v.reasons.join(' '), /Google Workspace behind it/);
});

test('verdict: no MX / null MX / NXDOMAIN / DNS failure = CANNOT TELL', async () => {
  assert.equal(computeVerdict(await audit('nomx.example')).level, LEVELS.CANNOT_TELL);
  assert.equal(computeVerdict(await audit('nullmx.example')).level, LEVELS.CANNOT_TELL);
  const nx = computeVerdict(await audit('doesnotexist.example'));
  assert.equal(nx.level, LEVELS.CANNOT_TELL);
  assert.match(nx.reasons[0], /does not exist/);
  const failed = await runAudit('cf-fwd.example', mockResolver(ZONE, { fail: new Set(['cf-fwd.example']) }));
  assert.equal(failed.domainStatus, 'error');
  assert.match(computeVerdict(failed).reasons[0], /DNS lookups failed/);
});

test('self-check: Workspace "yes" -> NOT AFFECTED, with a caveat when MX is not Google', async () => {
  const v = computeVerdict(await audit('cf-fwd.example'), { isWorkspace: 'yes' });
  assert.equal(v.level, LEVELS.NOT_AFFECTED);
  assert.equal(v.refined, true);
  assert.match(v.reasons.join(' '), /do not point to Google/);
});

test('self-check: sending/pulling inside Gmail upgrades POSSIBLY to VERY LIKELY', async () => {
  const a = await audit('fm.example');
  assert.equal(computeVerdict(a, { sendInGmail: 'yes' }).level, LEVELS.VERY_LIKELY);
  assert.equal(computeVerdict(a, { pullIntoGmail: 'yes' }).level, LEVELS.VERY_LIKELY);
  assert.equal(computeVerdict(a, { sendInGmail: 'unsure', pullIntoGmail: 'unsure' }).level, LEVELS.POSSIBLY);
});

test('self-check: no + no downgrades to NOT AFFECTED; partial answers keep DNS verdict', async () => {
  const a = await audit('cf-fwd.example');
  const v = computeVerdict(a, { sendInGmail: 'no', pullIntoGmail: 'no', isWorkspace: 'no' });
  assert.equal(v.level, LEVELS.NOT_AFFECTED);
  assert.match(v.label, /no Gmail Send-as/);
  assert.equal(computeVerdict(a, { sendInGmail: 'no' }).level, LEVELS.VERY_LIKELY);
  assert.equal(computeVerdict(await audit('nomx.example'), { sendInGmail: 'yes' }).level, LEVELS.VERY_LIKELY);
});

test('self-check: sending as a Workspace-hosted address from another Gmail = POSSIBLY', async () => {
  const v = computeVerdict(await audit('ws.example'), { sendInGmail: 'yes', isWorkspace: 'no' });
  assert.equal(v.level, LEVELS.POSSIBLY);
});

test('baseVerdict is independent of answers', async () => {
  const a = await audit('fm.example');
  assert.equal(baseVerdict(a).level, LEVELS.POSSIBLY);
});

test('plan: Cloudflare forwarder ranks relay option first with Cloudflare Email Service first', async () => {
  const a = await audit('cf-fwd.example');
  const { verdict, plan } = evaluate(a);
  assert.equal(detectScenario(a, verdict), 'forwarder-cloudflare');
  assert.deepEqual(plan.options.map((o) => o.id), ['relay', 'mailbox', 'workspace', 'gmail-app']);
  assert.equal(plan.options[0].recommended, true);
  const relays = plan.options[0].relays;
  assert.equal(relays[0].id, 'cloudflare-email-service');
  assert.equal(relays[0].spf, null);
  assert.match(relays[0].spfNote, /cf-bounce/);
  const smtp2go = relays.find((r) => r.id === 'smtp2go');
  assert.equal(smtp2go.spf.record, 'v=spf1 include:_spf.mx.cloudflare.net include:_spf.google.com include:spf.smtp2go.com ~all');
  assert.equal(smtp2go.spf.lookupsAfter, 3);
  const mailgun = relays.find((r) => r.id === 'mailgun');
  assert.equal(mailgun.spf.lookupsAfter, 5); // 2 existing + mailgun.org (1) + 2 nested
  assert.ok(plan.options.find((o) => o.id === 'gmail-app').disabled);
  // Every option links somewhere official and states a cost class.
  for (const o of plan.options) assert.ok(o.costLabel, o.id);
});

test('plan: non-Cloudflare forwarder does not offer Cloudflare Email Service; adds DMARC row', async () => {
  const a = await audit('improv.example');
  const { plan } = evaluate(a);
  assert.equal(plan.scenario, 'forwarder');
  const relays = plan.options[0].relays;
  assert.ok(!relays.some((r) => r.id === 'cloudflare-email-service'));
  assert.equal(relays[0].spf.record, 'v=spf1 include:spf.smtp2go.com ~all');
  assert.ok(relays[0].dns.some((r) => r.name === '_dmarc.improv.example'));
  assert.match(plan.options[0].whatChanges.join(' '), /ImprovMX also sells its own outgoing SMTP/);
  assert.equal(rankRelays(a).length, rankRelays({ onCloudflareDns: true }).length - 1);
});

test('plan: mailbox scenario ranks using the existing mailbox first, no DNS change', async () => {
  const a = await audit('fm.example');
  const { plan } = evaluate(a);
  assert.equal(plan.scenario, 'mailbox');
  assert.deepEqual(plan.options.map((o) => o.id), ['client-existing', 'gmail-app', 'mailbox', 'workspace']);
  assert.equal(plan.options[0].dns.length, 0);
  assert.ok(!plan.options[1].disabled);
  // Moving away from Fastmail should not suggest Fastmail.
  assert.ok(!plan.options[2].providers.some((p) => p.id === 'fastmail'));
  // Workspace SPF is merged with the existing record (keeps ?all).
  const ws = plan.options[3].dns.find((r) => r.type === 'TXT');
  assert.equal(ws.value, 'v=spf1 include:spf.messagingengine.com include:_spf.google.com ?all');
});

test('plan: forwarder move to mailbox starts a fresh SPF record', async () => {
  const { plan } = evaluate(await audit('cf-fwd.example'));
  const proton = plan.options.find((o) => o.id === 'mailbox').providers.find((p) => p.id === 'proton');
  assert.equal(proton.dns[1].value, 'v=spf1 include:_spf.protonmail.ch ~all');
  assert.equal(proton.dns[0].type, 'MX');
});

test('plan: Workspace / not-affected scenarios have no options', async () => {
  const ws = evaluate(await audit('ws.example')).plan;
  assert.equal(ws.scenario, 'workspace');
  assert.equal(ws.options.length, 0);
  const a = await audit('cf-fwd.example');
  const p = buildPlan(a, computeVerdict(a, { sendInGmail: 'no', pullIntoGmail: 'no' }));
  assert.equal(p.scenario, 'not-affected');
  assert.equal(p.options.length, 0);
});

test('plan: hygiene recommendations for missing SPF/DMARC', async () => {
  const { plan } = evaluate(await audit('improv.example'));
  assert.match(plan.hygiene.join(' '), /SPF/);
  assert.match(plan.hygiene.join(' '), /_dmarc\.improv\.example/);
});

test('report: Markdown contains verdict, records, plan and source link', async () => {
  const a = await audit('me@cf-fwd.example');
  const answers = { sendInGmail: 'yes' };
  const { verdict, plan } = evaluate(a, answers);
  const md = toMarkdown(a, verdict, plan, answers);
  assert.match(md, /^# Gmail Send-As 2027 check: cf-fwd\.example/);
  assert.match(md, /\*\*VERY LIKELY AFFECTED\*\*/);
  assert.match(md, /route1\.mx\.cloudflare\.net/);
  assert.match(md, /include:spf\.smtp2go\.com/);
  assert.match(md, /support\.google\.com\/mail\/answer\/17101213/);
  assert.match(md, /\?d=cf-fwd\.example/);
  assert.match(md, /Self-check answers/);
  assert.match(md, /Not affiliated with Google/);
});
