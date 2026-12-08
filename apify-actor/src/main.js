import { Actor } from 'apify';
import { createResolver } from './lib/dns.js';
import { runAudit, evaluate } from './lib/audit.js';
import { toMarkdown } from './lib/report.js';

const CHECKER = 'https://gmail-sendas-2027.pages.dev/';
const MAX_DOMAINS = 5000;
const FREE_PLAN_MAX = 25;
const PARALLEL = 8;

function row(raw, audit, ev) {
  const domain = audit.input.domain;
  const v = ev.verdict; const plan = ev.plan;
  const top = plan?.options?.[0];
  const relay = top?.relays?.[0];
  return {
    input: raw, domain, email: audit.input.email,
    verdict: v.label, verdictLevel: v.level, reasons: v.reasons,
    receivingProvider: audit.mx.primary?.name ?? null, receivingType: audit.mx.category ?? null,
    mxHosts: (audit.mx.records || []).map((r) => r.host),
    onCloudflareDns: !!audit.onCloudflareDns, nameservers: audit.nameservers || [],
    spfRecord: audit.spf.record ?? null, spfSenders: (audit.spf.senders || []).map((s) => s.name),
    spfLookups: audit.spf.lookups ?? null, spfIssues: [...(audit.spf.errors || []), ...(audit.spf.warnings || [])],
    dmarcPolicy: audit.dmarc.policy ?? null, dmarcRecord: audit.dmarc.record ?? null, dmarcIssues: [...(audit.dmarc.errors || []), ...(audit.dmarc.warnings || [])],
    dkimSelectorsFound: (audit.dkim.found || []).map((d) => `${d.selector}${d.provider ? ` (${d.provider})` : ''}`),
    recommendedOption: top?.title ?? null,
    migrationOptions: (plan?.options || []).map((o) => o.title),
    suggestedRelay: relay?.name ?? null, suggestedSpfRecord: relay?.spf?.record ?? null,
    checkerUrl: `${CHECKER}?d=${encodeURIComponent(domain)}`,
    reportMarkdown: toMarkdown(audit, v, plan, {}),
    checkedAt: new Date(audit.checkedAt ?? Date.now()).toISOString(),
    status: 'ok',
  };
}

await Actor.init();
try {
  const input = (await Actor.getInput()) || {};
  const raw = (Array.isArray(input.domains) ? input.domains : []).map((d) => String(d ?? '').trim()).filter(Boolean);
  const seen = new Set(); let list = raw.filter((d) => { const k = d.toLowerCase(); if (seen.has(k)) return false; seen.add(k); return true; });
  if (!list.length) throw new Error('Please add at least one email address or domain in "Domains or email addresses".');
  const paying = process.env.APIFY_USER_IS_PAYING !== '0';
  const cap = Math.min(MAX_DOMAINS, paying ? MAX_DOMAINS : FREE_PLAN_MAX);
  if (list.length > cap) { console.log(`Checking the first ${cap} of ${list.length} entries${paying ? '' : ' (Apify free plan limit; any paid plan allows ' + MAX_DOMAINS + ')'}.`); list = list.slice(0, cap); }
  const onlyAffected = input.onlyAffected === true;
  const resolver = createResolver();
  let next = 0; let ok = 0; let failed = 0; let stop = false; const counts = {};
  async function worker() {
    while (!stop && next < list.length) {
      const item = list[next++];
      try {
        const audit = await runAudit(item, resolver);
        if (!audit.ok) { failed++; await Actor.pushData({ input: item, status: 'invalid_input', errorMessage: audit.error }); continue; }
        const r = row(item, audit, evaluate(audit, {}));
        counts[r.verdict] = (counts[r.verdict] || 0) + 1; ok++;
        const charge = await Actor.charge({ eventName: 'domain-checked' });
        if (charge?.eventChargeLimitReached) { stop = true; console.log('Maximum cost per run reached; stopping.'); }
        if (onlyAffected && !/AFFECTED/.test(r.verdict.replace('NOT AFFECTED', ''))) continue;
        await Actor.pushData(r);
      } catch (e) { failed++; await Actor.pushData({ input: item, status: 'error', errorMessage: String(e?.message || e).slice(0, 200) }); }
    }
  }
  await Promise.all(Array.from({ length: Math.min(PARALLEL, list.length) }, worker));
  await Actor.setValue('SUMMARY', { checked: ok, failed, verdicts: counts });
  console.log(`Checked ${ok} domain(s), ${failed} failed. Verdicts: ${JSON.stringify(counts)}`);
  if (!ok) throw new Error('No entry could be checked. Use domains (example.com) or email addresses (you@example.com).');
  await Actor.exit(`Checked ${ok} domain(s).`);
} catch (error) {
  await Actor.fail(String(error?.message || error).slice(0, 300));
}
