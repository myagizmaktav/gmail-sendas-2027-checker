// DMARC record lookup and parsing. Pure module, no DOM access.

import { txtRecords } from './dns.js';

export function isDmarcRecord(txt) {
  return /^v=DMARC1\s*(;|$)/i.test(String(txt || '').trim());
}

/** Parse "v=DMARC1; p=none; rua=mailto:..." into a tag map. */
export function parseDmarc(record) {
  const tags = {};
  for (const part of String(record || '').split(';')) {
    const i = part.indexOf('=');
    if (i === -1) continue;
    const k = part.slice(0, i).trim().toLowerCase();
    const v = part.slice(i + 1).trim();
    if (k && !(k in tags)) tags[k] = v;
  }
  return tags;
}

const POLICIES = new Set(['none', 'quarantine', 'reject']);

/**
 * Analyse _dmarc.<domain>.
 * @param {string} domain
 * @param {{query: Function}} resolver
 */
export async function analyzeDmarc(domain, resolver) {
  const name = `_dmarc.${domain}`;
  const res = await resolver.query(name, 'TXT');
  return evaluateDmarc(res);
}

/** Evaluate an already-fetched _dmarc TXT result (exported for tests). */
export function evaluateDmarc(res) {
  const warnings = [];
  const errors = [];
  if (!res || res.status === 'ERROR') {
    return { status: 'error', record: null, policy: null, subdomainPolicy: null, pct: null, rua: [], ruf: [], warnings, errors: [`Could not look up DMARC: ${res?.error || 'unknown error'}`] };
  }
  const records = txtRecords(res).filter(isDmarcRecord);
  if (records.length === 0) {
    warnings.push('No DMARC record. Since February 2024 Gmail and Yahoo require DMARC for bulk senders, and it helps every domain against spoofing. Start with "v=DMARC1; p=none; rua=mailto:you@yourdomain".');
    return { status: 'missing', record: null, policy: null, subdomainPolicy: null, pct: null, rua: [], ruf: [], warnings, errors };
  }
  if (records.length > 1) errors.push('More than one DMARC record; receivers ignore DMARC entirely in that case.');
  const record = records[0];
  const tags = parseDmarc(record);
  const policy = tags.p ? tags.p.toLowerCase() : null;
  const subdomainPolicy = tags.sp ? tags.sp.toLowerCase() : null;
  if (!policy) errors.push('DMARC record has no "p=" policy tag.');
  else if (!POLICIES.has(policy)) errors.push(`Unknown DMARC policy "p=${tags.p}".`);
  else if (policy === 'none') warnings.push('Policy is "p=none" (monitoring only). Fine to start with; move to "quarantine" or "reject" once reports look clean.');
  const pct = tags.pct !== undefined ? Number(tags.pct) : null;
  if (pct !== null && pct < 100) warnings.push(`"pct=${tags.pct}": the policy only applies to part of the failing mail.`);
  const split = (v) => (v ? v.split(',').map((x) => x.trim()).filter(Boolean) : []);
  const rua = split(tags.rua);
  const ruf = split(tags.ruf);
  if (rua.length === 0) warnings.push('No "rua=" address, so you get no aggregate reports about who sends as your domain.');
  return {
    status: errors.length ? 'error' : 'ok',
    record,
    policy,
    subdomainPolicy,
    pct,
    adkim: tags.adkim || null,
    aspf: tags.aspf || null,
    rua,
    ruf,
    warnings,
    errors,
  };
}
