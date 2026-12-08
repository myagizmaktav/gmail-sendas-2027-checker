// Central configuration. Pure data, no DOM access.

/** Public site URL (canonical). Update after the final domain is chosen. */
export const SITE_URL = 'https://gmail-sendas-2027.pages.dev/';

/** Link for agencies/MSPs who want to check many domains at once. */
export const BULK_CHECK_URL = 'https://apify.com/myagizm/gmail-send-as-2027-checker';

/** Google's announcement this tool is based on. */
export const GOOGLE_CHANGE_URL = 'https://support.google.com/mail/answer/17101213';

/**
 * DNS-over-HTTPS JSON endpoints, in order of preference.
 * Both are queried with GET ?name=..&type=.. and return the same JSON shape.
 */
export const DOH_ENDPOINTS = [
  {
    id: 'cloudflare',
    label: 'Cloudflare DNS (1.1.1.1)',
    url: 'https://cloudflare-dns.com/dns-query',
    headers: { accept: 'application/dns-json' },
  },
  {
    id: 'google',
    label: 'Google Public DNS (8.8.8.8)',
    url: 'https://dns.google/resolve',
    headers: {},
  },
];

/** Per-query timeout in milliseconds. */
export const DNS_TIMEOUT_MS = 6000;

/** RFC 7208 section 4.6.4: maximum number of DNS-querying SPF terms. */
export const SPF_LOOKUP_LIMIT = 10;

/** RFC 7208 section 4.6.4: maximum number of "void" lookups. */
export const SPF_VOID_LOOKUP_LIMIT = 2;
