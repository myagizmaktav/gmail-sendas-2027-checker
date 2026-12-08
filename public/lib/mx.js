// MX-based receiving-provider detection. Pure module, no DOM access.
//
// Categories:
//   forwarder - forwards mail elsewhere (usually to a personal Gmail);
//               there is no mailbox to log into for this address
//   workspace - Google Workspace (Gmail for business)
//   mailbox   - a real mailbox provider with its own IMAP/SMTP
//   unknown   - self-hosted, hosting company, security gateway, or not recognised

/**
 * @typedef {object} MxProvider
 * @property {string} id
 * @property {string} name
 * @property {'forwarder'|'workspace'|'mailbox'|'unknown'} category
 * @property {RegExp} re   Tested against the lower-cased MX host without trailing dot.
 * @property {string} [note]
 * @property {boolean} [gateway]  Inbound filtering service in front of another mailbox.
 * @property {boolean} [consumer] Consumer webmail (not a custom-domain product).
 */

/** @type {MxProvider[]} Order matters: first match wins. */
export const MX_PROVIDERS = [
  // --- Forwarders --------------------------------------------------------
  {
    id: 'cloudflare-routing',
    name: 'Cloudflare Email Routing',
    category: 'forwarder',
    re: /^route\d+\.mx\.cloudflare\.net$/,
    note: 'Forwards mail to a destination address (often a personal Gmail). It does not provide a mailbox or outgoing SMTP for people.',
  },
  {
    id: 'improvmx',
    name: 'ImprovMX',
    category: 'forwarder',
    re: /(^|\.)improvmx\.com$/,
    note: 'Email forwarding service.',
  },
  {
    id: 'forwardemail',
    name: 'Forward Email',
    category: 'forwarder',
    re: /(^|\.)forwardemail\.net$/,
    note: 'Email forwarding service.',
  },
  {
    id: 'namecheap-forwarding',
    name: 'Namecheap email forwarding',
    category: 'forwarder',
    re: /^eforward\d*\.registrar-servers\.com$/,
    note: 'Free forwarding included with Namecheap domains.',
  },
  {
    id: 'porkbun-forwarding',
    name: 'Porkbun email forwarding',
    category: 'forwarder',
    re: /^fwd\d*\.porkbun\.com$/,
    note: 'Free forwarding included with Porkbun domains.',
  },
  {
    id: 'simplelogin',
    name: 'SimpleLogin',
    category: 'forwarder',
    re: /(^|\.)simplelogin\.co$/,
    note: 'Alias / forwarding service (part of Proton).',
  },
  {
    id: 'addy',
    name: 'addy.io (AnonAddy)',
    category: 'forwarder',
    re: /(^|\.)(addy\.io|anonaddy\.me|anonaddy\.com)$/,
    note: 'Alias / forwarding service.',
  },
  {
    id: 'mailgun-inbound',
    name: 'Mailgun inbound routing',
    category: 'forwarder',
    re: /^mx[ab]\.(eu\.)?mailgun\.org$/,
    note: 'Inbound routes usually forward to another inbox or an application.',
  },

  // --- Google ------------------------------------------------------------
  {
    id: 'google-workspace',
    name: 'Google Workspace',
    category: 'workspace',
    re: /^((alt\d+\.)?aspmx\.l\.google\.com|aspmx\d*\.googlemail\.com|smtp\.google\.com)$/,
  },
  {
    id: 'gmail-consumer',
    name: 'Gmail (consumer)',
    category: 'mailbox',
    consumer: true,
    re: /^(alt\d+\.)?gmail-smtp-in\.l\.google\.com$/,
  },

  // --- Mailbox providers ------------------------------------------------
  {
    id: 'outlook-consumer',
    name: 'Outlook.com (consumer)',
    category: 'mailbox',
    consumer: true,
    re: /\.olc\.protection\.outlook\.com$/,
  },
  {
    id: 'microsoft-365',
    name: 'Microsoft 365 / Exchange Online',
    category: 'mailbox',
    re: /(\.mail\.protection\.outlook\.com|\.mx\.microsoft)$/,
  },
  {
    id: 'zoho',
    name: 'Zoho Mail',
    category: 'mailbox',
    re: /(^|\.)(zoho\.(com|eu|in|com\.au|jp|com\.cn|sa|uk|ca)|zohomail\.(com|eu|in))$/,
  },
  { id: 'fastmail', name: 'Fastmail', category: 'mailbox', re: /(^|\.)messagingengine\.com$/ },
  {
    id: 'proton',
    name: 'Proton Mail',
    category: 'mailbox',
    re: /^(mail|mailsec)\.protonmail\.ch$/,
  },
  {
    id: 'icloud',
    name: 'iCloud Mail (iCloud+ custom domain)',
    category: 'mailbox',
    re: /^mx\d+\.mail\.icloud\.com$/,
  },
  {
    id: 'namecheap-private-email',
    name: 'Namecheap Private Email',
    category: 'mailbox',
    re: /(^|\.)(privateemail\.com|jellyfish\.systems)$/,
  },
  {
    id: 'godaddy',
    name: 'GoDaddy email (secureserver.net)',
    category: 'mailbox',
    re: /(^|\.)secureserver\.net$/,
  },
  { id: 'ovh', name: 'OVHcloud email', category: 'mailbox', re: /(^|\.)(ovh\.net|mail\.ovh\.net|ovh\.ca)$/ },
  { id: 'gandi', name: 'Gandi Mail', category: 'mailbox', re: /(^|\.)gandi\.net$/ },
  { id: 'migadu', name: 'Migadu', category: 'mailbox', re: /(^|\.)migadu\.com$/ },
  { id: 'purelymail', name: 'Purelymail', category: 'mailbox', re: /(^|\.)purelymail\.com$/ },
  { id: 'mailbox-org', name: 'mailbox.org', category: 'mailbox', re: /(^|\.)mailbox\.org$/ },
  { id: 'yandex', name: 'Yandex 360 Mail', category: 'mailbox', re: /(^|\.)yandex\.(net|ru|com)$/ },
  { id: 'mxroute', name: 'MXRoute', category: 'mailbox', re: /(^|\.)(mxrouting\.net|mxlogin\.com)$/ },
  { id: 'titan', name: 'Titan Email', category: 'mailbox', re: /(^|\.)titan\.email$/ },
  { id: 'hostinger', name: 'Hostinger Email', category: 'mailbox', re: /(^|\.)hostinger\.(com|net|io)$/ },
  {
    id: 'ionos',
    name: 'IONOS (1&1) Mail',
    category: 'mailbox',
    re: /(^|\.)(ionos\.(com|de|co\.uk|es|fr|it|ca|mx)|1and1\.(com|de|co\.uk|es|fr)|kundenserver\.de)$/,
  },
  { id: 'strato', name: 'STRATO Mail', category: 'mailbox', re: /(^|\.)rzone\.de$/ },
  { id: 'yahoo', name: 'Yahoo / AOL Mail', category: 'mailbox', re: /(^|\.)yahoodns\.net$/ },
  { id: 'mailru', name: 'Mail.ru', category: 'mailbox', re: /(^|\.)mail\.ru$/ },
  {
    id: 'amazon-workmail',
    name: 'Amazon WorkMail / SES inbound',
    category: 'mailbox',
    re: /^inbound-smtp\.[a-z0-9-]+\.amazonaws\.com$/,
  },
  { id: 'rackspace', name: 'Rackspace Email', category: 'mailbox', re: /(^|\.)emailsrvr\.com$/ },
  { id: 'gmx', name: 'GMX / WEB.DE', category: 'mailbox', re: /(^|\.)(gmx\.net|web\.de)$/ },
  { id: 'tuta', name: 'Tuta (Tutanota)', category: 'mailbox', re: /(^|\.)tutanota\.de$/ },

  // --- Inbound security gateways (the real mailbox is behind them) ------
  {
    id: 'cloudflare-email-security',
    name: 'Cloudflare Email Security (gateway)',
    category: 'unknown',
    gateway: true,
    re: /\.inbound\.cf-emailsecurity\.net$/,
  },
  { id: 'mimecast', name: 'Mimecast (gateway)', category: 'unknown', gateway: true, re: /(^|\.)mimecast\.(com|co\.za)$/ },
  { id: 'proofpoint', name: 'Proofpoint (gateway)', category: 'unknown', gateway: true, re: /(^|\.)(pphosted\.com|ppe-hosted\.com)$/ },
  { id: 'barracuda', name: 'Barracuda (gateway)', category: 'unknown', gateway: true, re: /(^|\.)barracudanetworks\.com$/ },
];

/** Classify a single MX host name. */
export function classifyMxHost(host, domain = '') {
  const h = String(host || '').toLowerCase().replace(/\.$/, '');
  for (const p of MX_PROVIDERS) {
    if (p.re.test(h)) return p;
  }
  const d = String(domain || '').toLowerCase();
  if (d && (h === d || h.endsWith(`.${d}`))) {
    return {
      id: 'self-hosted',
      name: 'Self-hosted or web-hosting mail server',
      category: 'unknown',
      note: 'The mail server is on your own domain, typical for cPanel/Plesk hosting mailboxes or a self-run server.',
    };
  }
  return {
    id: 'unknown',
    name: 'Unrecognised mail server',
    category: 'unknown',
    note: 'Could be a hosting company, an on-premises server or a provider not in our table.',
  };
}

/**
 * Classify a list of MX records.
 * @param {{priority:number, host:string}[]} records
 * @param {string} domain
 */
export function classifyMx(records, domain = '') {
  const list = (Array.isArray(records) ? records : [])
    .map((r) => ({ priority: Number(r.priority) || 0, host: String(r.host || '').toLowerCase().replace(/\.$/, '') }))
    .sort((a, b) => a.priority - b.priority || a.host.localeCompare(b.host));
  // RFC 7505 "null MX": the domain explicitly accepts no mail.
  if (list.length === 1 && list[0].host === '') {
    return { status: 'null-mx', records: list, providers: [], primary: null, category: 'none', mixed: false };
  }
  if (list.length === 0) {
    return { status: 'no-mx', records: [], providers: [], primary: null, category: 'none', mixed: false };
  }
  const withProvider = list.map((r) => ({ ...r, provider: classifyMxHost(r.host, domain) }));
  const providers = [];
  for (const r of withProvider) {
    if (!providers.some((p) => p.id === r.provider.id)) providers.push(r.provider);
  }
  // The lowest-priority-number MX is where mail actually goes first.
  const primary = withProvider[0].provider;
  return {
    status: 'ok',
    records: withProvider,
    providers,
    primary,
    category: primary.category,
    mixed: providers.length > 1,
  };
}
