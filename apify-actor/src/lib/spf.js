// SPF parsing, recursive DNS-lookup counting, sender recognition and
// record merging. Pure module: DNS access goes through an injected resolver
// with the shape { query(name, type) -> Promise<DnsResult> } (see dns.js).

import { txtRecords } from './dns.js';
import { SPF_LOOKUP_LIMIT, SPF_VOID_LOOKUP_LIMIT } from './config.js';

/**
 * Known sending services, matched against include:/redirect= targets.
 * kind: gmail | relay | mailbox | forwarder | marketing | hosting
 */
export const SPF_SENDERS = [
  { id: 'google', name: 'Google (Gmail / Workspace SMTP)', kind: 'gmail', re: /(^|\.)(_spf\.google\.com|_netblocks\d*\.google\.com|googlemail\.com)$/ },
  { id: 'cloudflare', name: 'Cloudflare Email Routing / Email Service', kind: 'forwarder', re: /^_spf\.mx\.cloudflare\.net$/ },
  { id: 'microsoft-365', name: 'Microsoft 365', kind: 'mailbox', re: /^spf\.protection\.outlook\.com$/ },
  { id: 'outlook-consumer', name: 'Outlook.com', kind: 'mailbox', re: /^(spf2?\.)?outlook\.com$/ },
  { id: 'zoho', name: 'Zoho Mail', kind: 'mailbox', re: /(^|\.)(zohomail\.(com|eu|in|com\.au|jp)|zoho\.(com|eu|in|com\.au|jp)|zcsend\.net)$/ },
  { id: 'fastmail', name: 'Fastmail', kind: 'mailbox', re: /(^|\.)messagingengine\.com$/ },
  { id: 'proton', name: 'Proton Mail', kind: 'mailbox', re: /(^|\.)protonmail\.ch$/ },
  { id: 'icloud', name: 'iCloud Mail', kind: 'mailbox', re: /(^|\.)icloud\.com$/ },
  { id: 'purelymail', name: 'Purelymail', kind: 'mailbox', re: /(^|\.)purelymail\.com$/ },
  { id: 'migadu', name: 'Migadu', kind: 'mailbox', re: /(^|\.)migadu\.com$/ },
  { id: 'mailbox-org', name: 'mailbox.org', kind: 'mailbox', re: /^mailbox\.org$/ },
  { id: 'mxroute', name: 'MXRoute', kind: 'mailbox', re: /(^|\.)(mxroute\.com|mxlogin\.com|mxrouting\.net)$/ },
  { id: 'namecheap-private-email', name: 'Namecheap Private Email', kind: 'mailbox', re: /(^|\.)(privateemail\.com|jellyfish\.systems)$/ },
  { id: 'namecheap-forwarding', name: 'Namecheap email forwarding', kind: 'forwarder', re: /^spf\.efwd\.registrar-servers\.com$/ },
  { id: 'porkbun-forwarding', name: 'Porkbun email forwarding', kind: 'forwarder', re: /^_spf\.porkbun\.com$/ },
  { id: 'improvmx', name: 'ImprovMX', kind: 'forwarder', re: /(^|\.)improvmx\.com$/ },
  { id: 'forwardemail', name: 'Forward Email', kind: 'forwarder', re: /(^|\.)forwardemail\.net$/ },
  { id: 'simplelogin', name: 'SimpleLogin', kind: 'forwarder', re: /(^|\.)simplelogin\.co$/ },
  { id: 'addy', name: 'addy.io', kind: 'forwarder', re: /(^|\.)(addy\.io|anonaddy\.(me|com))$/ },
  { id: 'godaddy', name: 'GoDaddy (secureserver.net)', kind: 'hosting', re: /(^|\.)secureserver\.net$/ },
  { id: 'titan', name: 'Titan Email', kind: 'mailbox', re: /(^|\.)titan\.email$/ },
  { id: 'hostinger', name: 'Hostinger', kind: 'hosting', re: /(^|\.)hostinger\.(com|net|io)$/ },
  { id: 'ionos', name: 'IONOS (1&1)', kind: 'hosting', re: /(^|\.)(perfora\.net|kundenserver\.de|ionos\.(com|de))$/ },
  { id: 'strato', name: 'STRATO', kind: 'hosting', re: /(^|\.)strato\.(com|de)$/ },
  { id: 'ovh', name: 'OVHcloud', kind: 'hosting', re: /(^|\.)ovh\.(com|net|ca)$/ },
  { id: 'gandi', name: 'Gandi', kind: 'hosting', re: /(^|\.)gandi\.net$/ },
  { id: 'rackspace', name: 'Rackspace Email', kind: 'mailbox', re: /(^|\.)emailsrvr\.com$/ },
  { id: 'yandex', name: 'Yandex', kind: 'mailbox', re: /(^|\.)yandex\.(net|ru|com)$/ },
  { id: 'mailru', name: 'Mail.ru', kind: 'mailbox', re: /(^|\.)mail\.ru$/ },
  { id: 'yahoo', name: 'Yahoo', kind: 'mailbox', re: /(^|\.)yahoo\.(com|net)$/ },
  { id: 'sendgrid', name: 'SendGrid', kind: 'relay', re: /(^|\.)sendgrid\.net$/ },
  { id: 'mailgun', name: 'Mailgun', kind: 'relay', re: /(^|\.)mailgun\.org$/ },
  { id: 'amazonses', name: 'Amazon SES', kind: 'relay', re: /(^|\.)amazonses\.com$/ },
  { id: 'smtp2go', name: 'SMTP2GO', kind: 'relay', re: /(^|\.)smtp2go\.com$/ },
  { id: 'brevo', name: 'Brevo (Sendinblue)', kind: 'relay', re: /(^|\.)(brevo\.com|sendinblue\.com)$/ },
  { id: 'mailjet', name: 'Mailjet', kind: 'relay', re: /(^|\.)mailjet\.com$/ },
  { id: 'mailchimp', name: 'Mailchimp', kind: 'marketing', re: /(^|\.)mcsv\.net$/ },
  { id: 'mandrill', name: 'Mailchimp Transactional (Mandrill)', kind: 'relay', re: /(^|\.)mandrillapp\.com$/ },
  { id: 'postmark', name: 'Postmark', kind: 'relay', re: /(^|\.)mtasv\.net$/ },
  { id: 'sparkpost', name: 'SparkPost', kind: 'relay', re: /(^|\.)sparkpostmail\.com$/ },
  { id: 'elasticemail', name: 'Elastic Email', kind: 'relay', re: /(^|\.)elasticemail\.com$/ },
  { id: 'mailchannels', name: 'MailChannels', kind: 'relay', re: /(^|\.)mailchannels\.net$/ },
  { id: 'mailersend', name: 'MailerSend', kind: 'relay', re: /(^|\.)mailersend\.net$/ },
  { id: 'hubspot', name: 'HubSpot', kind: 'marketing', re: /(^|\.)hubspotemail\.net$/ },
  { id: 'zendesk', name: 'Zendesk', kind: 'marketing', re: /(^|\.)zendesk\.com$/ },
  { id: 'salesforce', name: 'Salesforce', kind: 'marketing', re: /(^|\.)salesforce\.com$/ },
];

/** Match a domain from include:/redirect= to a known sender. */
export function recognizeSender(target) {
  const t = String(target || '').toLowerCase().replace(/\.$/, '');
  return SPF_SENDERS.find((s) => s.re.test(t)) || null;
}

const MECHANISMS = new Set(['all', 'include', 'a', 'mx', 'ptr', 'ip4', 'ip6', 'exists']);
const LOOKUP_TERMS = new Set(['include', 'a', 'mx', 'ptr', 'exists', 'redirect']);

export function isSpfRecord(txt) {
  return /^v=spf1(\s|$)/i.test(String(txt || '').trim());
}

/**
 * Parse an SPF record into terms (syntax only, no DNS).
 * @returns {{valid:boolean, terms:Array, errors:string[]}}
 */
export function parseSpf(record) {
  const errors = [];
  const text = String(record || '').trim();
  if (!isSpfRecord(text)) {
    return { valid: false, terms: [], errors: ['Record does not start with "v=spf1".'] };
  }
  const parts = text.split(/\s+/).slice(1);
  const terms = [];
  for (const raw of parts) {
    const mod = raw.match(/^([a-z][a-z0-9_.-]*)=(.*)$/i);
    if (mod) {
      terms.push({ raw, kind: 'modifier', name: mod[1].toLowerCase(), value: mod[2], qualifier: null });
      continue;
    }
    const m = raw.match(/^([+\-~?]?)([a-z0-9]+)(?:([:/])(.*))?$/i);
    if (!m) {
      errors.push(`Unrecognised term "${raw}".`);
      terms.push({ raw, kind: 'invalid', name: raw, value: '', qualifier: null });
      continue;
    }
    const qualifier = m[1] || '+';
    const name = m[2].toLowerCase();
    let value = '';
    if (m[3] === ':') value = m[4] || '';
    else if (m[3] === '/') value = `/${m[4] || ''}`;
    if (!MECHANISMS.has(name)) {
      errors.push(`Unknown mechanism "${raw}".`);
      terms.push({ raw, kind: 'invalid', name, value, qualifier });
      continue;
    }
    if ((name === 'include' || name === 'exists') && !value) {
      errors.push(`"${name}" needs a domain, e.g. ${name}:example.com.`);
    }
    terms.push({ raw, kind: 'mechanism', name, value, qualifier });
  }
  const redirects = terms.filter((t) => t.kind === 'modifier' && t.name === 'redirect');
  if (redirects.length > 1) errors.push('More than one "redirect=" modifier.');
  return { valid: errors.length === 0, terms, errors };
}

/** Pick the SPF record(s) out of a list of TXT strings. */
export function findSpfRecords(txts) {
  return (txts || []).filter(isSpfRecord);
}

/** The qualifier of the "all" mechanism, or null if absent. */
export function allQualifier(parsed) {
  const t = parsed.terms.find((x) => x.kind === 'mechanism' && x.name === 'all');
  return t ? t.qualifier : null;
}

/**
 * Recursively analyse the SPF policy of a domain.
 * @param {string} domain
 * @param {{query: Function}} resolver
 * @param {{maxQueries?: number, maxDepth?: number, txtResult?: object}} [opts]
 *        txtResult: an already-fetched TXT result for `domain` (saves a query).
 */
export async function analyzeSpf(domain, resolver, opts = {}) {
  const maxQueries = opts.maxQueries ?? 40;
  const maxDepth = opts.maxDepth ?? 10;
  const errors = [];
  const warnings = [];
  const senders = [];
  const state = { lookups: 0, voidLookups: 0, queries: 0, truncated: false, macros: false };

  const top = opts.txtResult || (await resolver.query(domain, 'TXT'));
  if (top.status === 'ERROR') {
    return {
      status: 'error',
      domain,
      records: [],
      record: null,
      tree: null,
      lookups: 0,
      voidLookups: 0,
      senders: [],
      errors: [`Could not look up TXT records: ${top.error}`],
      warnings: [],
      allQualifier: null,
      ownServers: false,
    };
  }
  const records = findSpfRecords(txtRecords(top));
  if (records.length === 0) {
    return {
      status: 'missing',
      domain,
      records: [],
      record: null,
      tree: null,
      lookups: 0,
      voidLookups: 0,
      senders: [],
      errors: [],
      warnings: ['No SPF record found. Receivers cannot tell which servers may send as this domain.'],
      allQualifier: null,
      ownServers: false,
    };
  }
  if (records.length > 1) {
    errors.push(`Found ${records.length} SPF records. Only one "v=spf1" record is allowed; receivers treat this as a permanent error (permerror). Merge them into one.`);
  }

  let ownServers = false;

  async function walk(name, record, depth, via, ancestors) {
    const parsed = parseSpf(record);
    const node = { domain: name, record, terms: [], errors: parsed.errors.slice() };
    if (depth === 0) {
      for (const e of parsed.errors) errors.push(e);
    }
    const hasAll = parsed.terms.some((t) => t.kind === 'mechanism' && t.name === 'all');
    for (const term of parsed.terms) {
      const entry = { ...term, lookup: false, child: null, sender: null };
      node.terms.push(entry);
      const isRedirect = term.kind === 'modifier' && term.name === 'redirect';
      const isLookup = (term.kind === 'mechanism' && LOOKUP_TERMS.has(term.name)) || isRedirect;
      if (!isLookup) continue;
      if (isRedirect && hasAll) {
        entry.ignored = true;
        if (depth === 0) warnings.push('"redirect=" is ignored because the record also has an "all" mechanism.');
        continue;
      }
      entry.lookup = true;
      state.lookups += 1;
      if (term.name === 'ptr' && depth === 0) {
        warnings.push('The "ptr" mechanism is deprecated (RFC 7208) and many receivers ignore it.');
      }
      if ((term.name === 'a' || term.name === 'mx') && depth === 0) ownServers = true;
      if (term.name !== 'include' && !isRedirect) continue;

      const target = term.value.toLowerCase().replace(/\.$/, '');
      const sender = recognizeSender(target);
      if (sender) {
        entry.sender = sender;
        if (!senders.some((s) => s.id === sender.id)) {
          senders.push({ ...sender, via: depth === 0 ? term.raw : `${via} > ${term.raw}` });
        }
      }
      if (target.includes('%')) {
        state.macros = true;
        continue; // macro-expanded at evaluation time; cannot be resolved here
      }
      if (ancestors.has(target)) {
        entry.loop = true;
        errors.push(`SPF loop: "${target}" includes itself (directly or indirectly).`);
        continue;
      }
      if (depth + 1 > maxDepth || state.queries >= maxQueries) {
        state.truncated = true;
        continue;
      }
      state.queries += 1;
      const res = await resolver.query(target, 'TXT');
      if (res.status === 'ERROR') {
        entry.error = `lookup failed (${res.error})`;
        warnings.push(`Could not resolve "${target}" (${res.error}); the lookup count may be incomplete.`);
        continue;
      }
      const childRecords = findSpfRecords(txtRecords(res));
      if (res.status === 'NXDOMAIN' || txtRecords(res).length === 0) state.voidLookups += 1;
      if (childRecords.length === 0) {
        entry.error = 'no SPF record at target';
        errors.push(`"${term.raw}" points to a name without an SPF record. Receivers treat this as a permanent error (permerror).`);
        continue;
      }
      if (childRecords.length > 1) {
        entry.error = 'multiple SPF records at target';
        errors.push(`"${target}" publishes more than one SPF record (permerror).`);
      }
      entry.child = await walk(target, childRecords[0], depth + 1, depth === 0 ? term.raw : `${via} > ${term.raw}`, new Set([...ancestors, target]));
    }
    return node;
  }

  const tree = await walk(domain.toLowerCase(), records[0], 0, '', new Set([domain.toLowerCase()]));
  const parsedTop = parseSpf(records[0]);
  const all = allQualifier(parsedTop);
  const hasRedirect = parsedTop.terms.some((t) => t.kind === 'modifier' && t.name === 'redirect');

  if (state.lookups > SPF_LOOKUP_LIMIT) {
    errors.push(`SPF needs ${state.lookups}${state.truncated ? '+' : ''} DNS lookups; the limit is ${SPF_LOOKUP_LIMIT}. Receivers return permerror and SPF fails.`);
  } else if (state.lookups >= SPF_LOOKUP_LIMIT - 1) {
    warnings.push(`SPF uses ${state.lookups} of ${SPF_LOOKUP_LIMIT} allowed DNS lookups. Adding another include may break it.`);
  }
  if (state.voidLookups > SPF_VOID_LOOKUP_LIMIT) {
    errors.push(`SPF has ${state.voidLookups} "void" lookups (names with no records); the limit is ${SPF_VOID_LOOKUP_LIMIT}.`);
  }
  if (all === '+') errors.push('"+all" lets every server on the internet send as this domain. Use "~all" or "-all".');
  else if (all === '?') warnings.push('"?all" (neutral) gives no protection. Prefer "~all" or "-all".');
  else if (all === null && !hasRedirect) warnings.push('No "all" mechanism at the end; unmatched senders get a neutral result. Prefer ending with "~all" or "-all".');
  if (state.macros) warnings.push('The record uses SPF macros; those parts cannot be resolved or counted precisely here.');
  if (state.truncated) warnings.push('The include chain was too long to resolve fully; the lookup count is a minimum.');

  return {
    status: errors.length ? 'error' : 'ok',
    domain,
    records,
    record: records[0],
    tree,
    lookups: state.lookups,
    lookupsTruncated: state.truncated,
    voidLookups: state.voidLookups,
    senders,
    errors,
    warnings,
    allQualifier: all,
    ownServers,
  };
}

/**
 * Count the DNS lookups an include target adds (1 for the include itself
 * plus everything nested inside it).
 */
export async function countIncludeLookups(target, resolver) {
  const res = await analyzeSpf(target, resolver, { maxQueries: 20 });
  if (res.status === 'missing' || res.record === null) return { lookups: 1, ok: false };
  return { lookups: 1 + res.lookups, ok: true };
}

/**
 * Merge an include into an existing SPF record.
 * Keeps every existing mechanism and the existing "all" qualifier, inserts
 * the include before "all" / "redirect=", and estimates the lookup count.
 *
 * @param {string|null} existing  Current SPF record, or null if none.
 * @param {string} include        Include domain, e.g. "spf.smtp2go.com".
 * @param {{existingLookups?: number, includeLookups?: number}} [opts]
 *        includeLookups: lookups the new include adds (default 1, i.e. unknown nesting).
 * @returns {{record: string, changed: boolean, lookupsAfter: number|null, warnings: string[]}}
 */
export function mergeSpf(existing, include, opts = {}) {
  const inc = String(include || '').trim().toLowerCase().replace(/^include:/, '');
  const addLookups = opts.includeLookups ?? 1;
  const warnings = [];
  if (!inc) throw new Error('include domain required');

  if (!existing || !isSpfRecord(existing)) {
    const lookupsAfter = addLookups;
    if (lookupsAfter > SPF_LOOKUP_LIMIT) warnings.push(`This include alone needs ${lookupsAfter} lookups (limit ${SPF_LOOKUP_LIMIT}).`);
    return { record: `v=spf1 include:${inc} ~all`, changed: true, lookupsAfter, warnings };
  }

  const parsed = parseSpf(existing);
  const existingLookups = opts.existingLookups ?? parsed.terms.filter((t) => (t.kind === 'mechanism' && LOOKUP_TERMS.has(t.name)) || (t.kind === 'modifier' && t.name === 'redirect')).length;
  const already = parsed.terms.some((t) => t.kind === 'mechanism' && t.name === 'include' && t.value.toLowerCase().replace(/\.$/, '') === inc);
  if (already) {
    return { record: existing.trim().replace(/\s+/g, ' '), changed: false, lookupsAfter: existingLookups, warnings: [`"include:${inc}" is already in your SPF record.`] };
  }

  const tokens = parsed.terms.map((t) => t.raw);
  let idx = parsed.terms.findIndex((t) => (t.kind === 'mechanism' && t.name === 'all') || t.kind === 'modifier');
  if (idx === -1) idx = tokens.length;
  tokens.splice(idx, 0, `include:${inc}`);
  const record = ['v=spf1', ...tokens].join(' ');

  const all = allQualifier(parsed);
  if (all === '+') warnings.push('Your record ends in "+all", which authorises everyone. Change it to "~all" (or "-all") while you are editing.');
  else if (all === '?') warnings.push('Your record ends in "?all" (neutral). Consider "~all" or "-all".');
  else if (all === null && !parsed.terms.some((t) => t.kind === 'modifier' && t.name === 'redirect')) {
    warnings.push('Your record has no "all" mechanism. Consider ending it with "~all".');
  }
  const lookupsAfter = existingLookups + addLookups;
  if (lookupsAfter > SPF_LOOKUP_LIMIT) {
    warnings.push(`The merged record would need about ${lookupsAfter} DNS lookups, above the limit of ${SPF_LOOKUP_LIMIT}. Remove includes for services you no longer use, or send through a subdomain.`);
  } else if (lookupsAfter >= SPF_LOOKUP_LIMIT - 1) {
    warnings.push(`The merged record would use about ${lookupsAfter} of ${SPF_LOOKUP_LIMIT} allowed lookups.`);
  }
  if (record.length > 255) warnings.push('The record is longer than 255 characters; most DNS dashboards split it automatically, otherwise split it into several quoted strings.');
  return { record, changed: true, lookupsAfter, warnings };
}
