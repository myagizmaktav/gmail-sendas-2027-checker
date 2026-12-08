#!/usr/bin/env node
// End-to-end check of the pure lib against real DNS (DoH).
// Usage: node scripts/live-check.mjs [domain ...]
// Exits non-zero if a domain with an expected verdict gets a different one.

import { createResolver } from '../public/lib/dns.js';
import { runAudit, evaluate } from '../public/lib/audit.js';

// Public domains whose setup is known at the time of writing. Expectations
// can drift if their owners change providers; the script reports that.
const DEFAULTS = [
  { d: 'google.com', expect: 'not-affected', why: 'Google Workspace MX' },
  { d: 'gmail.com', expect: 'not-affected', why: 'Gmail address' },
  { d: 'sindresorhus.com', expect: 'very-likely', why: 'Cloudflare Email Routing MX' },
  { d: 'leerob.io', expect: 'very-likely', why: 'ImprovMX MX' },
  { d: 'antfu.me', expect: 'very-likely', why: 'Forward Email MX' },
  { d: 'fastmail.com', expect: 'possibly', why: 'Fastmail mailbox' },
  { d: 'proton.me', expect: 'possibly', why: 'Proton mailbox' },
  { d: 'outlook.com', expect: 'possibly', why: 'consumer Outlook.com' },
  { d: 'jvns.ca', expect: 'possibly', why: 'Fastmail custom domain' },
  { d: 'troyhunt.com', expect: 'possibly', why: 'Microsoft 365' },
  { d: 'this-domain-should-not-exist-7f3a9c.com', expect: 'cannot-tell', why: 'NXDOMAIN' },
];

const args = process.argv.slice(2);
const targets = args.length ? args.map((d) => ({ d, expect: null, why: '' })) : DEFAULTS;

const resolver = createResolver();
let mismatches = 0;
const t0 = Date.now();

const results = await Promise.all(
  targets.map(async (t) => {
    const audit = await runAudit(t.d, resolver);
    return { t, audit };
  }),
);

for (const { t, audit } of results) {
  if (!audit.ok) {
    console.log(`\n${t.d}: INPUT ERROR ${audit.error}`);
    mismatches += 1;
    continue;
  }
  const { verdict, plan } = evaluate(audit);
  const ok = !t.expect || t.expect === verdict.level;
  if (!ok) mismatches += 1;
  const mx = audit.mx.status === 'ok' ? `${audit.mx.primary.name} [${audit.mx.primary.category}]` : audit.mx.status;
  console.log(`\n${ok ? 'OK  ' : 'DIFF'} ${t.d}  ->  ${verdict.label}${t.expect ? `  (expected ${t.expect}: ${t.why})` : ''}`);
  console.log(`     MX: ${mx}`);
  console.log(`     SPF: ${audit.spf.record || audit.spf.status} | lookups ${audit.spf.lookups}${audit.spf.lookupsTruncated ? '+' : ''} | senders: ${audit.spf.senders.map((s) => s.name).join(', ') || '-'}`);
  if (audit.spf.errors.length) console.log(`     SPF errors: ${audit.spf.errors.join(' | ')}`);
  console.log(`     DMARC: ${audit.dmarc.record ? `p=${audit.dmarc.policy}` : audit.dmarc.status}`);
  console.log(`     DKIM: ${audit.dkim.found.map((f) => `${f.selector} (${f.provider})`).join(', ') || 'none of the common selectors'}${audit.dkim.failed ? ` [${audit.dkim.failed} failed]` : ''}`);
  console.log(`     Cloudflare DNS: ${audit.onCloudflareDns} | plan: ${plan.scenario} -> ${plan.options.map((o) => o.id).join(', ') || 'none'}`);
}

console.log(`\n${results.length} domains, ${resolver.queryCount} DoH queries, ${Date.now() - t0} ms, ${mismatches} mismatch(es).`);
process.exit(mismatches ? 1 : 0);
