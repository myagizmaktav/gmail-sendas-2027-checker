// Personalised migration plan. Pure module, no DOM access.

import { mergeSpf } from './spf.js';
import {
  SMTP_RELAYS,
  MAILBOX_PROVIDERS,
  GOOGLE_WORKSPACE,
  MAIL_CLIENTS,
  GMAIL_LINKS,
  COST_LABELS,
} from './providers.js';
import { LEVELS } from './verdict.js';

/** Work out which setup we are dealing with. */
export function detectScenario(audit, verdict) {
  if (audit?.input?.kind === 'gmail') return 'gmail';
  if (verdict?.level === LEVELS.NOT_AFFECTED) {
    return audit?.mx?.primary?.category === 'workspace' ? 'workspace' : 'not-affected';
  }
  const mx = audit?.mx;
  if (!mx || mx.status !== 'ok') return 'unknown';
  if (mx.primary.category === 'workspace') return 'workspace';
  if (mx.primary.category === 'forwarder') {
    return mx.primary.id === 'cloudflare-routing' ? 'forwarder-cloudflare' : 'forwarder';
  }
  return 'mailbox';
}

/** Order relays for this domain: Cloudflare first if the zone is on Cloudflare DNS. */
export function rankRelays(audit) {
  const onCloudflare = Boolean(audit?.onCloudflareDns) || audit?.mx?.primary?.id === 'cloudflare-routing';
  return SMTP_RELAYS.filter((r) => !r.requiresCloudflareDns || onCloudflare).map((r) => ({ ...r }));
}

function dmarcRecord(domain) {
  return {
    type: 'TXT',
    name: `_dmarc.${domain}`,
    value: `v=DMARC1; p=none; rua=mailto:dmarc-reports@${domain}`,
    action: 'add',
    note: 'Only if you have no DMARC record yet. Make sure the rua address receives mail (a forwarded address is fine). Tighten to p=quarantine later.',
  };
}

function spfRow(domain, merged, existing) {
  return {
    type: 'TXT',
    name: domain,
    value: merged.record,
    action: existing ? 'replace' : 'add',
    note: existing ? `Replace the existing SPF record (${existing}). Keep exactly one "v=spf1" record.` : 'Add this SPF record.',
  };
}

/** SPF/DKIM/DMARC guidance for one relay, given the domain's current SPF. */
export function relayDnsPlan(relay, audit, includeLookups) {
  const domain = audit.input.domain;
  const spf = audit.spf || {};
  const existing = spf.status === 'missing' ? null : spf.record || null;
  const rows = [];
  let merged = null;
  if (relay.spfInclude) {
    merged = mergeSpf(existing, relay.spfInclude, {
      existingLookups: typeof spf.lookups === 'number' && existing ? spf.lookups : undefined,
      includeLookups: includeLookups ?? 1,
    });
    if (merged.changed) rows.push(spfRow(domain, merged, existing));
  }
  // Providers that create their own DNS records (Cloudflare on a Cloudflare
  // zone) need no manual DKIM/DMARC rows.
  if (!relay.requiresCloudflareDns) {
    rows.push({ type: 'DKIM', name: `(selector)._domainkey.${domain}`, value: 'Copy from the provider', action: 'add', note: relay.dkim });
    if (!audit.dmarc || audit.dmarc.status === 'missing') rows.push(dmarcRecord(domain));
  }
  return { merged, rows };
}

function clientsLinks() {
  return MAIL_CLIENTS.map((c) => ({ label: c.name, url: c.url }));
}

function optionRelay(audit, relays, relayLookups, scenario) {
  const domain = audit.input.domain;
  const fwdName = audit.mx?.primary?.name || 'your forwarding service';
  const relayPlans = relays.map((r) => {
    const { merged, rows } = relayDnsPlan(r, audit, relayLookups?.[r.id]);
    return {
      id: r.id,
      name: r.name,
      cost: r.cost,
      costLabel: COST_LABELS[r.cost],
      costNote: r.costNote || null,
      smtp: r.smtp,
      spfInclude: r.spfInclude,
      spfNote: r.spfNote,
      spf: merged,
      dkim: r.dkim,
      dmarc: r.dmarc,
      dns: rows,
      docsUrl: r.docsUrl,
      setupUrl: r.setupUrl || null,
      pricingUrl: r.pricingUrl,
    };
  });
  const ownSmtpNote =
    audit.mx?.primary?.id === 'improvmx' || audit.mx?.primary?.id === 'forwardemail'
      ? `${fwdName} also sells its own outgoing SMTP on some plans; check its docs before adding a second service.`
      : null;
  return {
    id: 'relay',
    letter: 'b',
    title: `Keep ${scenario === 'unknown' ? 'your current receiving setup' : `receiving with ${fwdName}`}; send from a mail client through an SMTP relay`,
    summary: 'Smallest change. Mail keeps arriving in Gmail exactly as today. You stop sending as this address from Gmail web and instead send from a desktop or mobile mail client that has your Gmail inbox and an extra sender identity for this address.',
    whatChanges: [
      'Receiving: no change, forwarding into Gmail keeps working.',
      `Sending: from a mail client (Thunderbird, Apple Mail, Outlook, eM Client) using an SMTP relay authorised for ${domain}.`,
      'Gmail web/app can no longer send as this address after January 2027.',
      ...(ownSmtpNote ? [ownSmtpNote] : []),
    ],
    cost: 'free-tier',
    costLabel: 'Free to low cost, depending on the relay',
    steps: [
      'Pick a relay below and add your domain there. It will show the exact DKIM (and sometimes SPF/verification) records to publish.',
      `Publish those records${relayPlans.some((r) => r.spf?.changed) ? ' and the merged SPF record we generated' : ''}. Keep exactly one SPF record.`,
      'Install a mail client and add your existing Gmail account with IMAP (forwarded mail already lands there).',
      `Add a second identity for your ${domain} address and set its outgoing (SMTP) server to the relay. In Thunderbird: Account Settings > Manage Identities.`,
      'Send a test to a different mailbox. In Gmail open it, choose "Show original" and check SPF, DKIM and DMARC all say PASS.',
      `Remove the old "Send mail as" entry for this address in Gmail settings once the new setup works.`,
    ],
    dns: [],
    relays: relayPlans,
    links: [
      { label: 'Thunderbird: Using identities', url: 'https://support.mozilla.org/kb/using-identities' },
      ...clientsLinks(),
    ],
  };
}

function optionMailbox(audit, scenario) {
  const domain = audit.input.domain;
  const current = audit.mx?.primary;
  const providers = MAILBOX_PROVIDERS.filter((p) => p.id !== current?.id).map((p) => {
    const spf = audit.spf || {};
    const existing = spf.status === 'missing' ? null : spf.record || null;
    // Moving mailboxes replaces the old receiving provider, so start a fresh
    // record from the new provider's include when the old one was a forwarder.
    const merged = mergeSpf(scenario.startsWith('forwarder') ? null : existing, p.spfInclude, {
      existingLookups: scenario.startsWith('forwarder') ? 0 : spf.lookups,
      includeLookups: 1,
    });
    return {
      id: p.id,
      name: p.name,
      cost: p.cost,
      costLabel: COST_LABELS[p.cost],
      costNote: p.costNote || null,
      dns: [
        { type: 'MX', name: domain, value: p.mx.join(' / '), action: 'replace', note: `Replace ALL current MX records. ${p.mxNote || 'Typical values; copy the exact ones from the provider\'s setup screen.'}` },
        { type: 'TXT', name: domain, value: merged.record, action: existing ? 'replace' : 'add', note: scenario.startsWith('forwarder') ? `Replaces your old SPF. Re-add includes for other services you still send through.` : 'Merged with your existing SPF record.' },
        { type: 'DKIM', name: `(selector)._domainkey.${domain}`, value: 'Copy from the provider', action: 'add', note: p.dkim },
      ],
      spfWarnings: merged.warnings,
      docsUrl: p.docsUrl,
      pricingUrl: p.pricingUrl,
    };
  });
  return {
    id: 'mailbox',
    letter: 'c',
    title: 'Move the address to a full mailbox provider',
    summary: 'Get a real mailbox with its own webmail, apps and IMAP/SMTP for this domain. You can still forward a copy into Gmail (forwarding is not affected), but you send from the provider\'s apps or a mail client.',
    whatChanges: [
      'Receiving: MX records move to the new provider (the forwarder or old host stops receiving).',
      'Sending: from the provider\'s webmail/apps or any IMAP/SMTP client, including the Gmail mobile app.',
      'Old mail already in Gmail stays there.',
    ],
    cost: 'paid',
    costLabel: 'Free tier to paid, depending on provider (check current price)',
    steps: [
      'Choose a provider and add your domain; it shows the exact DNS records.',
      'Lower the TTL of your MX records a day ahead if you can, then switch MX, SPF and DKIM as shown.',
      'Add DMARC if you do not have it yet.',
      'Create the mailbox/aliases, then set up your devices with IMAP/SMTP or the provider\'s app.',
      'Optional: forward a copy to Gmail from the new provider if you still want everything in one inbox.',
    ],
    dns: audit.dmarc?.status === 'missing' ? [dmarcRecord(domain)] : [],
    providers,
    links: [],
  };
}

function optionWorkspace(audit, scenario) {
  const domain = audit.input.domain;
  const spf = audit.spf || {};
  const existing = spf.status === 'missing' ? null : spf.record || null;
  const merged = mergeSpf(scenario.startsWith('forwarder') ? null : existing, GOOGLE_WORKSPACE.spfInclude, {
    existingLookups: scenario.startsWith('forwarder') ? 0 : spf.lookups,
    includeLookups: 1,
  });
  return {
    id: 'workspace',
    letter: 'a',
    title: 'Move the domain to Google Workspace',
    summary: 'Keeps the Gmail interface. Workspace "Send as" and aliases are not affected by the change. It is a separate Google account from your personal Gmail, so plan to import old mail if you need it there.',
    whatChanges: [
      'Receiving: MX records point to Google.',
      'Sending: from Gmail as a Workspace user, with aliases for extra addresses.',
      'A new, separate Google account per user; billing per user.',
    ],
    cost: 'paid',
    costLabel: COST_LABELS.paid,
    steps: [
      'Sign up for Google Workspace with your domain and verify ownership (a TXT record).',
      'Create your user and any aliases.',
      'Switch MX to Google and update SPF as shown.',
      'Generate a DKIM key in the Admin console, publish it at google._domainkey, then start authentication.',
      'Add DMARC if missing. Import old mail with the Data migration service if needed.',
    ],
    dns: [
      { type: 'MX', name: domain, value: GOOGLE_WORKSPACE.mx.join(' / '), action: 'replace', note: `Replace ALL current MX records. ${GOOGLE_WORKSPACE.mxNote}` },
      { type: 'TXT', name: domain, value: merged.record, action: existing ? 'replace' : 'add', note: scenario.startsWith('forwarder') ? 'Replaces your old SPF. Re-add includes for other services you still send through.' : 'Merged with your existing SPF record.' },
      { type: 'DKIM', name: `google._domainkey.${domain}`, value: 'Generated in the Admin console', action: 'add', note: GOOGLE_WORKSPACE.dkim },
      ...(audit.dmarc?.status === 'missing' ? [dmarcRecord(domain)] : []),
    ],
    spfWarnings: merged.warnings,
    links: [
      { label: 'Set up MX records for Google Workspace', url: GOOGLE_WORKSPACE.docsUrl },
      { label: 'Set up SPF (Workspace)', url: GOOGLE_WORKSPACE.spfUrl },
      { label: 'Set up DKIM (Workspace)', url: GOOGLE_WORKSPACE.dkimUrl },
      { label: 'Set up DMARC (Workspace)', url: GOOGLE_WORKSPACE.dmarcUrl },
      { label: 'Google Workspace pricing', url: GOOGLE_WORKSPACE.pricingUrl },
    ],
  };
}

function optionGmailApp(audit, scenario) {
  const needsMailbox = scenario.startsWith('forwarder') || scenario === 'unknown';
  return {
    id: 'gmail-app',
    letter: 'd',
    title: 'Use the Gmail mobile app with the account added via IMAP/SMTP',
    summary: needsMailbox
      ? 'Only possible once the address has a real mailbox (see "Move the address to a full mailbox provider"). A forwarder has no IMAP mailbox to add.'
      : 'Google says third-party accounts added to the Gmail mobile app keep working. Add this mailbox as a separate account in the app with its own IMAP and SMTP settings.',
    whatChanges: [
      'The address appears as its own account inside the Gmail app on Android/iOS.',
      'Gmail on the web will no longer show or send from it.',
    ],
    cost: 'free',
    costLabel: COST_LABELS.free,
    steps: needsMailbox
      ? ['First move the address to a mailbox provider (see the mailbox-provider option).', 'Then in the Gmail app: Add another account > Other, and enter the IMAP/SMTP settings from your provider.']
      : ['In the Gmail app: Add another account > Other.', 'Enter your mail host\'s IMAP and SMTP server names and your password (or an app password).', 'Remove the POP / "Send mail as" entries from Gmail web settings when you are done.'],
    dns: [],
    disabled: needsMailbox,
    links: [{ label: 'Gmail Help: Add another email account in the Gmail app', url: GMAIL_LINKS.addAccountApp }],
  };
}

function optionExistingClient(audit) {
  const domain = audit.input.domain;
  const primary = audit.mx?.primary;
  const host = primary && !primary.gateway && !['unknown', 'self-hosted'].includes(primary.id) ? primary.name : 'your mail provider';
  const spfMissing = !audit.spf || audit.spf.status === 'missing';
  return {
    id: 'client-existing',
    letter: 'b',
    title: `Use ${host} directly: its webmail/app or a desktop client with IMAP/SMTP`,
    summary: 'Your address already has a real mailbox, so no DNS change is needed for sending. Read and send it where it lives instead of inside Gmail.',
    whatChanges: [
      'Stop POP-fetching it into Gmail and stop "Send mail as" in Gmail.',
      `Read and send with ${host}'s own webmail/app, or a mail client using its IMAP/SMTP servers.`,
      'If you want new mail to still show up in Gmail, set up forwarding at the mail host (forwarding into Gmail is not affected) and reply from the client.',
    ],
    cost: 'free',
    costLabel: COST_LABELS.free,
    steps: [
      `Find the IMAP and SMTP server names in ${host}'s help pages or control panel.`,
      'Add the account to Thunderbird, Apple Mail, Outlook or eM Client, or to the Gmail mobile app (next option).',
      'Remove the POP / "Check mail from other accounts" and "Send mail as" entries in Gmail settings.',
      'Messages already imported into Gmail stay there.',
    ],
    dns: spfMissing
      ? [{ type: 'TXT', name: domain, value: 'v=spf1 include:<your host\'s SPF domain> ~all', action: 'add', note: 'Your domain has no SPF record. Ask your host for the correct include.' }]
      : [],
    links: clientsLinks(),
  };
}

/**
 * Build the migration plan.
 * @param {object} audit
 * @param {object} verdict
 * @param {{relayLookups?: Record<string, number>}} [extra]
 */
export function buildPlan(audit, verdict, extra = {}) {
  const scenario = detectScenario(audit, verdict);
  const domain = audit.input.domain;
  const hygiene = [];
  if (audit.spf?.status === 'missing' && scenario !== 'gmail') hygiene.push('Add an SPF record for every service that sends as your domain.');
  if (audit.spf?.errors?.length) hygiene.push('Fix the SPF errors listed above; a broken SPF record makes receivers treat it as a failure.');
  if (audit.dmarc?.status === 'missing' && scenario !== 'gmail') hygiene.push(`Add a DMARC record at _dmarc.${domain}, starting with p=none.`);

  if (scenario === 'gmail') {
    return { scenario, title: 'Nothing to migrate', intro: 'Gmail addresses are not affected by this change.', options: [], hygiene };
  }
  if (scenario === 'workspace' || scenario === 'not-affected') {
    return {
      scenario,
      title: 'No migration needed',
      intro:
        scenario === 'workspace'
          ? 'Your domain runs on Google Workspace. Keep sending from the Workspace account (or its aliases); that is not affected.'
          : 'Based on your answers you do not use the features that are ending. Forwarding into Gmail keeps working.',
      options: [],
      hygiene,
    };
  }

  const relays = rankRelays(audit);
  let options;
  if (scenario === 'mailbox') {
    options = [optionExistingClient(audit), optionGmailApp(audit, scenario), optionMailbox(audit, scenario), optionWorkspace(audit, scenario)];
  } else {
    options = [optionRelay(audit, relays, extra.relayLookups, scenario), optionMailbox(audit, scenario), optionWorkspace(audit, scenario), optionGmailApp(audit, scenario)];
  }
  options.forEach((o, i) => {
    o.rank = i + 1;
    o.recommended = i === 0;
  });
  const intro =
    scenario === 'mailbox'
      ? 'Your address already has a real mailbox, so the simplest fix is to stop routing it through Gmail and use it directly.'
      : scenario === 'unknown'
        ? 'We could not see how this address receives mail, so these are the general options for a custom-domain address used in Gmail.'
        : 'Your address is a forwarder into Gmail. Receiving can stay as it is; what needs replacing is how you send.';
  return { scenario, title: 'Your migration plan', intro, options, hygiene };
}
