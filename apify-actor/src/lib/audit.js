// Orchestrates one check: input -> DNS lookups -> analysis.
// Pure module (no DOM). Reusable from Node for bulk audits:
//
//   import { createResolver } from './dns.js';
//   import { runAudit } from './audit.js';
//   const audit = await runAudit('example.com', createResolver());

import { parseInput } from './domain.js';
import { mxRecords, isFailure } from './dns.js';
import { classifyMx } from './mx.js';
import { analyzeSpf, countIncludeLookups } from './spf.js';
import { evaluateDmarc } from './dmarc.js';
import { probeDkim } from './dkim.js';
import { SMTP_RELAYS } from './providers.js';
import { computeVerdict } from './verdict.js';
import { buildPlan } from './plan.js';

/**
 * Run all lookups for one address/domain.
 * @param {string} raw  user input (email, domain, URL)
 * @param {{query: Function, queryCount?: number}} resolver
 * @param {{onProgress?: (step: string) => void, now?: () => number}} [opts]
 */
export async function runAudit(raw, resolver, opts = {}) {
  const now = opts.now || (() => Date.now());
  const progress = opts.onProgress || (() => {});
  const started = now();
  const input = parseInput(raw);
  if (!input.ok) return { ok: false, error: input.error };
  const { domain } = input;

  progress('Looking up MX, SPF, DMARC and name servers');
  const [mxRes, txtRes, dmarcRes, nsRes, dkim] = await Promise.all([
    resolver.query(domain, 'MX'),
    resolver.query(domain, 'TXT'),
    resolver.query(`_dmarc.${domain}`, 'TXT'),
    resolver.query(domain, 'NS'),
    probeDkim(domain, resolver),
  ]);

  progress('Resolving SPF includes');
  const spf = await analyzeSpf(domain, resolver, { txtResult: txtRes });

  let domainStatus = 'ok';
  if (isFailure(mxRes) && isFailure(txtRes)) domainStatus = 'error';
  else if (mxRes.status === 'NXDOMAIN') domainStatus = 'nxdomain';

  const mx = isFailure(mxRes)
    ? { status: 'error', records: [], providers: [], primary: null, category: 'none', mixed: false, error: mxRes.error }
    : classifyMx(mxRecords(mxRes), domain);

  const nameservers = (nsRes.answers || []).filter((a) => a.type === 'NS').map((a) => a.data.replace(/\.$/, '').toLowerCase());
  const onCloudflareDns = nameservers.length > 0 && nameservers.every((n) => n.endsWith('.ns.cloudflare.com'));
  const dmarc = evaluateDmarc(dmarcRes);

  progress('Estimating SPF lookups for suggested relays');
  const relayLookups = {};
  await Promise.all(
    SMTP_RELAYS.filter((r) => r.spfInclude).map(async (r) => {
      try {
        const c = await countIncludeLookups(r.spfInclude, resolver);
        relayLookups[r.id] = c.lookups;
      } catch {
        relayLookups[r.id] = 1;
      }
    }),
  );

  const resolversUsed = [...new Set([mxRes, txtRes, dmarcRes, nsRes].map((r) => r.resolver).filter(Boolean))];

  return {
    ok: true,
    input,
    checkedAt: new Date(now()).toISOString(),
    durationMs: now() - started,
    domainStatus,
    mx,
    spf,
    dmarc,
    dkim,
    nameservers,
    onCloudflareDns,
    relayLookups,
    resolversUsed,
    queryCount: resolver.queryCount ?? null,
  };
}

/** Convenience: verdict + plan for an audit and a set of self-check answers. */
export function evaluate(audit, answers = {}) {
  const verdict = computeVerdict(audit, answers);
  const plan = buildPlan(audit, verdict, { relayLookups: audit.relayLookups });
  return { verdict, plan };
}
