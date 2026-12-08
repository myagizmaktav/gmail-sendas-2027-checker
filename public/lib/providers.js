// Catalogue of migration targets: SMTP relays, mailbox providers and mail
// clients. Pure data. Prices are deliberately NOT stated: each entry links to
// the provider's own pricing page so users can check the current price.
//
// cost: 'free' | 'free-tier' | 'low' | 'paid'
//   free      - no charge for this use
//   free-tier - a free plan exists with limits (check current limits)
//   low       - inexpensive paid plan or pay-as-you-go
//   paid      - per-user subscription

export const COST_LABELS = {
  free: 'Free',
  'free-tier': 'Free tier available (check current limits)',
  low: 'Low cost (check current price)',
  paid: 'Paid subscription (check current price)',
};

/** Outgoing SMTP relays you can use from a desktop or mobile mail client. */
export const SMTP_RELAYS = [
  {
    id: 'cloudflare-email-service',
    name: 'Cloudflare Email Service (Email Sending)',
    cost: 'low',
    costNote: 'Sending to arbitrary recipients needs the Workers Paid plan; on Workers Free it only sends to verified destination addresses.',
    smtp: 'smtp.mx.cloudflare.net, port 465 (implicit TLS). Username: api_token. Password: an API token with "Email Sending: Edit".',
    requiresCloudflareDns: true,
    spfInclude: null,
    spfNote: 'No change to your root SPF record is needed: Cloudflare adds SPF, MX and DKIM records on the "cf-bounce" subdomain when you onboard the domain.',
    dkim: 'Added automatically at cf-bounce._domainkey.<domain> during onboarding.',
    dmarc: 'Cloudflare adds a _dmarc record if you do not have one.',
    docsUrl: 'https://developers.cloudflare.com/email-service/api/send-emails/smtp/',
    setupUrl: 'https://developers.cloudflare.com/email-service/get-started/send-emails/',
    pricingUrl: 'https://developers.cloudflare.com/email-service/platform/pricing/',
  },
  {
    id: 'smtp2go',
    name: 'SMTP2GO',
    cost: 'free-tier',
    smtp: 'mail.smtp2go.com (ports listed in their setup guide), with an SMTP user you create.',
    spfInclude: 'spf.smtp2go.com',
    spfNote: 'SMTP2GO verifies a sender domain with CNAME records (return-path and DKIM). Follow their domain-verification screen; adding the SPF include is harmless if they ask for it.',
    dkim: 'CNAME record(s) shown on the sender-domain verification screen.',
    dmarc: 'Publish your own _dmarc record (start with p=none).',
    docsUrl: 'https://www.smtp2go.com/setupguide/',
    pricingUrl: 'https://www.smtp2go.com/pricing/',
  },
  {
    id: 'brevo',
    name: 'Brevo (formerly Sendinblue)',
    cost: 'free-tier',
    smtp: 'smtp-relay.brevo.com, port 587, with the SMTP key from your Brevo account.',
    spfInclude: 'spf.brevo.com',
    spfNote: 'Brevo authenticates domains mainly through a verification code and DKIM. Use the records its domain-authentication screen shows.',
    dkim: 'Records shown in Brevo under Senders, Domains & Dedicated IPs.',
    dmarc: 'Brevo asks for a _dmarc record if you do not have one.',
    docsUrl: 'https://developers.brevo.com/docs/smtp-integration',
    pricingUrl: 'https://www.brevo.com/pricing/',
  },
  {
    id: 'amazon-ses',
    name: 'Amazon SES',
    cost: 'low',
    costNote: 'Pay-as-you-go. New accounts start in a sandbox and must request production access.',
    smtp: 'email-smtp.<region>.amazonaws.com, port 587, with SES SMTP credentials (not your AWS keys).',
    spfInclude: 'amazonses.com',
    spfNote: 'By default SES uses its own MAIL FROM domain, so DMARC passes through DKIM. "include:amazonses.com" is only needed on a custom MAIL FROM subdomain.',
    dkim: 'Easy DKIM: three CNAME records shown in the SES console.',
    dmarc: 'Publish your own _dmarc record.',
    docsUrl: 'https://docs.aws.amazon.com/ses/latest/dg/send-email-smtp.html',
    pricingUrl: 'https://aws.amazon.com/ses/pricing/',
  },
  {
    id: 'mailgun',
    name: 'Mailgun',
    cost: 'low',
    smtp: 'smtp.mailgun.org (or smtp.eu.mailgun.org), port 587, with domain SMTP credentials.',
    spfInclude: 'mailgun.org',
    spfNote: 'Mailgun usually recommends a sending subdomain (e.g. mg.example.com). If you send from the root domain, add the include to the root SPF.',
    dkim: 'A TXT record at a selector Mailgun generates, shown in the domain settings.',
    dmarc: 'Publish your own _dmarc record.',
    docsUrl: 'https://documentation.mailgun.com/',
    pricingUrl: 'https://www.mailgun.com/pricing/',
  },
  {
    id: 'mxroute',
    name: 'MXRoute',
    cost: 'low',
    costNote: 'A full mailbox host; can also be used only for sending.',
    smtp: 'Your MXRoute server name (shown in the welcome email / panel), ports 465 or 587.',
    spfInclude: 'mxroute.com',
    spfNote: 'MXRoute documents "include:mxroute.com".',
    dkim: 'TXT record at x._domainkey, copied from the control panel.',
    dmarc: 'Publish your own _dmarc record.',
    docsUrl: 'https://docs.mxroute.com/',
    pricingUrl: 'https://mxroute.com/',
  },
  {
    id: 'purelymail',
    name: 'Purelymail',
    cost: 'low',
    costNote: 'A low-cost mailbox host; SMTP sending comes with the mailbox.',
    smtp: 'smtp.purelymail.com, ports 465 or 587.',
    spfInclude: '_spf.purelymail.com',
    spfNote: 'Purelymail documents "include:_spf.purelymail.com".',
    dkim: 'Three CNAME records (purelymail1/2/3._domainkey) shown when you add the domain.',
    dmarc: 'Purelymail suggests a _dmarc record when you add the domain.',
    docsUrl: 'https://purelymail.com/docs',
    pricingUrl: 'https://purelymail.com/pricing',
  },
];

/** Full mailbox providers that host your custom domain (IMAP + SMTP). */
export const MAILBOX_PROVIDERS = [
  {
    id: 'fastmail',
    name: 'Fastmail',
    cost: 'paid',
    mx: ['10 in1-smtp.messagingengine.com', '20 in2-smtp.messagingengine.com'],
    spfInclude: 'spf.messagingengine.com',
    dkim: 'Three CNAMEs: fm1, fm2, fm3._domainkey (values shown in Fastmail settings).',
    docsUrl: 'https://www.fastmail.help/hc/en-us/articles/360058753394-Custom-DNS-records',
    pricingUrl: 'https://www.fastmail.com/pricing/',
  },
  {
    id: 'proton',
    name: 'Proton Mail',
    cost: 'paid',
    costNote: 'Custom domains need a paid plan.',
    mx: ['10 mail.protonmail.ch', '20 mailsec.protonmail.ch'],
    spfInclude: '_spf.protonmail.ch',
    dkim: 'Three CNAMEs: protonmail, protonmail2, protonmail3._domainkey (values shown in Proton settings), plus a verification TXT.',
    docsUrl: 'https://proton.me/support/custom-domain',
    pricingUrl: 'https://proton.me/mail/pricing',
  },
  {
    id: 'zoho',
    name: 'Zoho Mail',
    cost: 'free-tier',
    costNote: 'A free plan exists with limits; check whether IMAP/SMTP access is included in the plan you pick.',
    mx: ['10 mx.zoho.com', '20 mx2.zoho.com', '50 mx3.zoho.com'],
    mxNote: 'Hostnames depend on your Zoho data centre (e.g. mx.zoho.eu); use the ones shown in your Zoho admin console.',
    spfInclude: 'zohomail.com',
    dkim: 'TXT record at a selector you choose in the Zoho admin console.',
    docsUrl: 'https://www.zoho.com/mail/help/adminconsole/domain-verification.html',
    pricingUrl: 'https://www.zoho.com/mail/zohomail-pricing.html',
  },
  {
    id: 'migadu',
    name: 'Migadu',
    cost: 'low',
    mx: ['10 aspmx1.migadu.com', '20 aspmx2.migadu.com'],
    spfInclude: 'spf.migadu.com',
    dkim: 'Three CNAMEs: key1, key2, key3._domainkey (values shown in the Migadu admin).',
    docsUrl: 'https://www.migadu.com/guides/',
    pricingUrl: 'https://www.migadu.com/pricing/',
  },
  {
    id: 'purelymail',
    name: 'Purelymail',
    cost: 'low',
    mx: ['50 mailserver.purelymail.com'],
    spfInclude: '_spf.purelymail.com',
    dkim: 'Three CNAMEs: purelymail1, purelymail2, purelymail3._domainkey.',
    docsUrl: 'https://purelymail.com/docs',
    pricingUrl: 'https://purelymail.com/pricing',
  },
  {
    id: 'mailbox-org',
    name: 'mailbox.org',
    cost: 'paid',
    mx: ['10 mxext1.mailbox.org', '10 mxext2.mailbox.org', '20 mxext3.mailbox.org'],
    mxNote: 'Use the exact MX values from the mailbox.org custom-domain guide.',
    spfInclude: 'mailbox.org',
    dkim: 'CNAME records shown in the mailbox.org domain settings.',
    docsUrl: 'https://kb.mailbox.org/en/private/custom-domains/',
    pricingUrl: 'https://mailbox.org/en/prices',
  },
  {
    id: 'icloud',
    name: 'iCloud+ Custom Email Domain',
    cost: 'paid',
    costNote: 'Included with an iCloud+ subscription.',
    mx: ['10 mx01.mail.icloud.com', '10 mx02.mail.icloud.com'],
    spfInclude: 'icloud.com',
    dkim: 'CNAME at sig1._domainkey (value shown during setup), plus a verification TXT.',
    docsUrl: 'https://support.apple.com/en-us/102540',
    pricingUrl: 'https://www.apple.com/icloud/',
  },
];

export const GOOGLE_WORKSPACE = {
  id: 'google-workspace',
  name: 'Google Workspace',
  cost: 'paid',
  mx: ['1 smtp.google.com'],
  mxNote: 'Google currently documents a single MX record, smtp.google.com; older setups with ASPMX.L.GOOGLE.COM keep working.',
  spfInclude: '_spf.google.com',
  dkim: 'Generate a key in the Admin console (Apps > Google Workspace > Gmail > Authenticate email), publish it at google._domainkey, then click "Start authentication".',
  docsUrl: 'https://support.google.com/a/answer/140034',
  spfUrl: 'https://support.google.com/a/answer/33786',
  dkimUrl: 'https://support.google.com/a/answer/174124',
  dmarcUrl: 'https://support.google.com/a/answer/2466580',
  pricingUrl: 'https://workspace.google.com/pricing',
};

/** Mail clients that support IMAP/SMTP and multiple sender identities. */
export const MAIL_CLIENTS = [
  { id: 'thunderbird', name: 'Thunderbird (Windows, macOS, Linux; free)', url: 'https://www.thunderbird.net/', identitiesUrl: 'https://support.mozilla.org/kb/using-identities' },
  { id: 'apple-mail', name: 'Apple Mail (macOS, iOS; built in)', url: 'https://support.apple.com/guide/mail/welcome/mac' },
  { id: 'outlook', name: 'Microsoft Outlook (Windows, macOS, mobile)', url: 'https://support.microsoft.com/en-us/outlook' },
  { id: 'em-client', name: 'eM Client (Windows, macOS)', url: 'https://www.emclient.com/' },
];

export const GMAIL_LINKS = {
  change: 'https://support.google.com/mail/answer/17101213',
  sendAs: 'https://support.google.com/mail/answer/22370',
  addAccountApp: 'https://support.google.com/mail/answer/6078445',
  gmailInOtherClient: 'https://support.google.com/mail/answer/7126229',
  senderGuidelines: 'https://support.google.com/mail/answer/81126',
};

export function findRelay(id) {
  return SMTP_RELAYS.find((r) => r.id === id) || null;
}

export function findMailbox(id) {
  return MAILBOX_PROVIDERS.find((m) => m.id === id) || null;
}
