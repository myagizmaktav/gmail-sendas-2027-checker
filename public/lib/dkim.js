// DKIM selector probing. DKIM selectors cannot be listed via DNS, so we try
// a set of common ones in parallel. Absence of a match does NOT prove DKIM
// is missing; it only means none of these selectors is published.
// Pure module, no DOM access.

import { txtRecords, cnameTargets } from './dns.js';

/** Common selectors and the provider each usually indicates. */
export const DKIM_SELECTORS = [
  { selector: 'google', provider: 'Google Workspace' },
  { selector: 'selector1', provider: 'Microsoft 365' },
  { selector: 'selector2', provider: 'Microsoft 365' },
  { selector: 'cf2024-1', provider: 'Cloudflare Email Routing' },
  { selector: 'cf-bounce', provider: 'Cloudflare Email Service (sending)' },
  { selector: 'zmail', provider: 'Zoho Mail (common choice)' },
  { selector: 'fm1', provider: 'Fastmail' },
  { selector: 'fm2', provider: 'Fastmail' },
  { selector: 'protonmail', provider: 'Proton Mail' },
  { selector: 'protonmail2', provider: 'Proton Mail' },
  { selector: 'sig1', provider: 'iCloud+ custom domain' },
  { selector: 'x', provider: 'MXRoute' },
  { selector: 'key1', provider: 'Migadu' },
  { selector: 'purelymail1', provider: 'Purelymail' },
  { selector: 'mbo0001', provider: 'mailbox.org' },
  { selector: 's1', provider: 'SendGrid' },
  { selector: 's2', provider: 'SendGrid' },
  { selector: 'k1', provider: 'Mailchimp / Mandrill' },
  { selector: 'mandrill', provider: 'Mailchimp Transactional (Mandrill)' },
  { selector: 'mailjet', provider: 'Mailjet' },
  { selector: 'brevo1', provider: 'Brevo' },
  { selector: 'smtp', provider: 'Mailgun (common choice)' },
  { selector: 'dkim', provider: 'Generic (used by SimpleLogin and others)' },
  { selector: 'default', provider: 'Generic (cPanel / web hosting)' },
  { selector: 'mail', provider: 'Generic (Yandex 360 and others)' },
];

/** CNAME targets reveal the real signer even for generic selector names. */
const CNAME_HINTS = [
  [/\.fmhosted\.com$/, 'Fastmail'],
  [/\.onmicrosoft\.com$/, 'Microsoft 365'],
  [/(^|\.)simplelogin\.co$/, 'SimpleLogin'],
  [/(^|\.)migadu\.com$/, 'Migadu'],
  [/(^|\.)purelymail\.com$/, 'Purelymail'],
  [/(^|\.)(brevo\.com|sendinblue\.com)$/, 'Brevo'],
  [/(^|\.)mcsv\.net$/, 'Mailchimp'],
  [/(^|\.)mandrillapp\.com$/, 'Mailchimp Transactional (Mandrill)'],
  [/(^|\.)sendgrid\.net$/, 'SendGrid'],
  [/(^|\.)proton(mail)?\.ch$/, 'Proton Mail'],
  [/(^|\.)icloudmailadmin\.com$/, 'iCloud+ custom domain'],
  [/(^|\.)smtp2go\.net$/, 'SMTP2GO'],
  [/(^|\.)mailgun\.org$/, 'Mailgun'],
  [/(^|\.)amazonses\.com$/, 'Amazon SES'],
  [/(^|\.)improvmx\.com$/, 'ImprovMX'],
  [/(^|\.)forwardemail\.net$/, 'Forward Email'],
  [/(^|\.)(addy\.io|anonaddy\.(me|com))$/, 'addy.io'],
  [/(^|\.)mxrouting\.net$/, 'MXRoute'],
  [/(^|\.)zoho\.(com|eu|in)$/, 'Zoho Mail'],
  [/(^|\.)mtasv\.net$/, 'Postmark'],
  [/(^|\.)sparkpostmail\.com$/, 'SparkPost'],
];

export function providerFromCname(target) {
  const t = String(target || '').toLowerCase().replace(/\.$/, '');
  const hit = CNAME_HINTS.find(([re]) => re.test(t));
  return hit ? hit[1] : null;
}

/** Look up the provider label for a selector name. */
export function selectorProvider(selector) {
  const s = String(selector || '').toLowerCase();
  return DKIM_SELECTORS.find((x) => x.selector === s)?.provider || null;
}

/** Parse "v=DKIM1; k=rsa; p=..." into tags. */
export function parseDkim(record) {
  const tags = {};
  for (const part of String(record || '').split(';')) {
    const i = part.indexOf('=');
    if (i === -1) continue;
    tags[part.slice(0, i).trim().toLowerCase()] = part.slice(i + 1).replace(/\s+/g, '').trim();
  }
  return tags;
}

/** True if the TXT string looks like a DKIM key record. */
export function isDkimRecord(txt) {
  const t = String(txt || '');
  return /(^|;)\s*v=DKIM1\s*(;|$)/i.test(t) || /(^|;)\s*p=/i.test(t);
}

/** Rough RSA key size from the base64 SubjectPublicKeyInfo length. */
export function estimateRsaBits(p) {
  if (!p) return null;
  const bytes = Math.floor((p.replace(/=+$/, '').length * 3) / 4);
  if (bytes < 120) return null;
  if (bytes < 200) return 1024;
  if (bytes < 330) return 2048;
  if (bytes < 600) return 4096;
  return null;
}

/**
 * Probe the common selectors in parallel.
 * A random "canary" selector is probed as well: some domains publish a
 * wildcard *._domainkey record (often "v=DKIM1; p=" to revoke everything),
 * which would otherwise make every selector look present.
 * @param {string} domain
 * @param {{query: Function}} resolver
 * @param {Array} [selectors]
 * @param {{canary?: string}} [opts]
 */
export async function probeDkim(domain, resolver, selectors = DKIM_SELECTORS, opts = {}) {
  const canary = opts.canary || `canary-${Math.random().toString(36).slice(2, 10)}`;
  const [canaryRes, ...results] = await Promise.all([
    resolver.query(`${canary}._domainkey.${domain}`, 'TXT'),
    ...selectors.map(async ({ selector, provider }) => {
      const res = await resolver.query(`${selector}._domainkey.${domain}`, 'TXT');
      return { selector, provider, res };
    }),
  ]);
  const wildcard = canaryRes.status === 'ERROR' ? null : txtRecords(canaryRes).find(isDkimRecord) || null;
  const found = [];
  const revoked = [];
  let failed = 0;
  for (const { selector, provider, res } of results) {
    if (res.status === 'ERROR') {
      failed += 1;
      continue;
    }
    const rec = txtRecords(res).find(isDkimRecord);
    if (!rec) continue;
    if (wildcard !== null && rec === wildcard) continue;
    const tags = parseDkim(rec);
    if (tags.p === '') {
      revoked.push(selector);
      continue;
    }
    const cname = cnameTargets(res)[0] || null;
    const hinted = cname ? providerFromCname(cname) : null;
    const keyType = (tags.k || 'rsa').toLowerCase();
    found.push({
      selector,
      provider: hinted || provider,
      selectorProvider: provider,
      cname,
      keyType,
      bits: keyType === 'rsa' ? estimateRsaBits(tags.p) : null,
      record: rec.length > 120 ? `${rec.slice(0, 117)}...` : rec,
    });
  }
  const warnings = [];
  for (const f of found) {
    if (f.bits === 1024) warnings.push(`Selector "${f.selector}" uses a 1024-bit RSA key; 2048-bit is recommended.`);
  }
  if (revoked.length) warnings.push(`Revoked (empty) keys at: ${revoked.join(', ')}.`);
  return {
    checked: selectors.length,
    failed,
    found,
    revoked,
    wildcard: wildcard
      ? { record: wildcard, revokesAll: parseDkim(wildcard).p === '' }
      : null,
    warnings,
    note: 'DKIM selectors cannot be listed. Not finding one of these common selectors does not prove DKIM is missing; your provider may use a different selector name.',
  };
}
