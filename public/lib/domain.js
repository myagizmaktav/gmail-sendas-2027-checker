// Input parsing: turn whatever the user typed into a domain name.
// Pure module, no DOM access. Works in browsers and Node >= 20.

const LABEL_RE = /^(?!-)[a-z0-9-]{1,63}(?<!-)$/;

/** Domains that are Google's own consumer Gmail addresses. */
export const GMAIL_DOMAINS = new Set(['gmail.com', 'googlemail.com']);

/**
 * Well-known consumer mailbox domains. Addresses here are the classic
 * "third-party" accounts Google's announcement talks about
 * (for example @outlook.com, @hotmail.com, @yahoo.com).
 */
export const CONSUMER_DOMAINS = new Map([
  ['outlook.com', 'Outlook.com (Microsoft)'],
  ['hotmail.com', 'Hotmail / Outlook.com (Microsoft)'],
  ['live.com', 'Outlook.com (Microsoft)'],
  ['msn.com', 'Outlook.com (Microsoft)'],
  ['yahoo.com', 'Yahoo Mail'],
  ['ymail.com', 'Yahoo Mail'],
  ['rocketmail.com', 'Yahoo Mail'],
  ['aol.com', 'AOL Mail'],
  ['icloud.com', 'iCloud Mail'],
  ['me.com', 'iCloud Mail'],
  ['mac.com', 'iCloud Mail'],
  ['proton.me', 'Proton Mail'],
  ['protonmail.com', 'Proton Mail'],
  ['pm.me', 'Proton Mail'],
  ['gmx.com', 'GMX'],
  ['gmx.net', 'GMX'],
  ['gmx.de', 'GMX'],
  ['web.de', 'WEB.DE'],
  ['mail.com', 'mail.com'],
  ['yandex.com', 'Yandex Mail'],
  ['yandex.ru', 'Yandex Mail'],
  ['mail.ru', 'Mail.ru'],
  ['zoho.com', 'Zoho Mail'],
  ['zohomail.com', 'Zoho Mail'],
  ['fastmail.com', 'Fastmail'],
  ['tutanota.com', 'Tuta'],
  ['tuta.com', 'Tuta'],
  ['hey.com', 'HEY'],
]);

/**
 * Normalise a hostname: lower-case, strip trailing dot, convert IDN to
 * punycode (via the WHATWG URL parser, available in browsers and Node).
 * Returns null if the value is not a plausible DNS name.
 */
export function normalizeDomain(value) {
  if (typeof value !== 'string') return null;
  let host = value.trim().toLowerCase().replace(/\.+$/, '');
  if (!host || host.length > 253) return null;
  if (/[^\p{L}\p{N}.-]/u.test(host)) return null;
  try {
    host = new URL(`http://${host}/`).hostname;
  } catch {
    return null;
  }
  const labels = host.split('.');
  if (labels.length < 2) return null;
  if (!labels.every((l) => LABEL_RE.test(l))) return null;
  // The TLD must not be purely numeric (rules out IPv4 literals).
  if (/^\d+$/.test(labels[labels.length - 1])) return null;
  return host;
}

/**
 * Parse free-form user input: an email address, a domain, "@domain",
 * a mailto: link or a URL.
 * @returns {{ok: true, domain: string, email: string|null, kind: string} | {ok: false, error: string}}
 */
export function parseInput(raw) {
  if (typeof raw !== 'string' || !raw.trim()) {
    return { ok: false, error: 'Enter an email address or a domain, for example you@example.com.' };
  }
  let value = raw.trim().replace(/^mailto:/i, '');
  // Strip a display name like "Jane <jane@example.com>".
  const angle = value.match(/<([^>]+)>/);
  if (angle) value = angle[1].trim();

  let email = null;
  let host = value;

  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(value)) {
    try {
      host = new URL(value).hostname;
    } catch {
      return { ok: false, error: 'That does not look like a valid address or domain.' };
    }
  } else if (value.includes('@')) {
    const at = value.lastIndexOf('@');
    const local = value.slice(0, at);
    host = value.slice(at + 1);
    if (local) {
      if (/\s/.test(local) || local.length > 64) {
        return { ok: false, error: 'The part before "@" does not look like a valid mailbox name.' };
      }
      email = `${local}@${host}`;
    }
  } else {
    host = value.split('/')[0];
  }

  host = host.replace(/^www\./i, '');
  const domain = normalizeDomain(host);
  if (!domain) {
    return { ok: false, error: 'That does not look like a valid domain name.' };
  }
  if (email) email = `${email.slice(0, email.lastIndexOf('@'))}@${domain}`;
  let kind = 'custom';
  if (GMAIL_DOMAINS.has(domain)) kind = 'gmail';
  else if (CONSUMER_DOMAINS.has(domain)) kind = 'consumer';
  return { ok: true, domain, email, kind };
}
