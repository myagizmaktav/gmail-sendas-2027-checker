// Verdict logic: combine DNS findings with the optional self-check answers.
// Pure module, no DOM access.

export const LEVELS = {
  NOT_AFFECTED: 'not-affected',
  VERY_LIKELY: 'very-likely',
  POSSIBLY: 'possibly',
  CANNOT_TELL: 'cannot-tell',
};

export const LEVEL_LABELS = {
  'not-affected': 'NOT AFFECTED',
  'very-likely': 'VERY LIKELY AFFECTED',
  possibly: 'POSSIBLY AFFECTED',
  'cannot-tell': 'CANNOT TELL',
};

/** The three self-check questions. Answers: 'yes' | 'no' | 'unsure'. */
export const SELF_CHECK_QUESTIONS = [
  {
    id: 'sendInGmail',
    text: 'Do you send email from this address inside Gmail (web or app), using "Send mail as"?',
    help: 'In Gmail on the web: Settings > See all settings > Accounts and Import > "Send mail as". If this address is listed there, answer yes.',
  },
  {
    id: 'pullIntoGmail',
    text: 'Do you pull this mailbox into Gmail with POP ("Check mail from other accounts") or Gmailify?',
    help: 'Same settings page, section "Check mail from other accounts". Plain forwarding to Gmail does not count.',
  },
  {
    id: 'isWorkspace',
    text: 'Is this address a Google Workspace account or a Workspace alias (you sign in to Google with it, or your admin added it as an alias)?',
    help: 'Paid Google Workspace (formerly G Suite) accounts are managed by an admin at admin.google.com.',
  },
];

function hasSender(spf, id) {
  return Boolean(spf?.senders?.some((s) => s.id === id));
}

function hasDkimFrom(dkim, providerLabel) {
  return Boolean(dkim?.found?.some((f) => f.provider === providerLabel || f.selectorProvider === providerLabel));
}

/**
 * Verdict from DNS alone.
 * @param {object} a  Audit result (see audit.js): { input, mx, spf, dkim, dmarc, domainStatus }
 */
export function baseVerdict(a) {
  const reasons = [];
  const input = a.input || {};
  const mx = a.mx || { status: 'no-mx', providers: [] };
  const spf = a.spf || {};
  const googleInSpf = hasSender(spf, 'google');

  if (input.kind === 'gmail') {
    return {
      level: LEVELS.NOT_AFFECTED,
      label: 'NOT AFFECTED (Gmail address)',
      reasons: [
        'This is a Gmail address. Google says "Send as" between Gmail addresses (Gmail-to-Gmail aliases) is not affected.',
      ],
    };
  }

  if (a.domainStatus === 'error') {
    return {
      level: LEVELS.CANNOT_TELL,
      label: LEVEL_LABELS['cannot-tell'],
      reasons: ['The DNS lookups failed (network problem, blocked DoH resolver or timeout). Try again in a moment.'],
    };
  }
  if (a.domainStatus === 'nxdomain') {
    return {
      level: LEVELS.CANNOT_TELL,
      label: LEVEL_LABELS['cannot-tell'],
      reasons: [`The domain "${input.domain}" does not exist in DNS. Check the spelling.`],
    };
  }
  if (mx.status === 'null-mx') {
    return {
      level: LEVELS.CANNOT_TELL,
      label: LEVEL_LABELS['cannot-tell'],
      reasons: ['The domain publishes a "null MX" record: it explicitly accepts no email, so there is no mailbox or forwarding to check.'],
    };
  }
  if (mx.status !== 'ok') {
    reasons.push('No MX records: this domain does not receive email (or receives it at a subdomain), so we cannot see how it is set up.');
    if (googleInSpf) reasons.push('Its SPF record authorises Google (_spf.google.com), which hints at sending through Gmail; answer the questions below for a clearer verdict.');
    return { level: LEVELS.CANNOT_TELL, label: LEVEL_LABELS['cannot-tell'], reasons };
  }

  const primary = mx.primary;
  if (mx.mixed) {
    reasons.push(`MX records point to more than one provider (${mx.providers.map((p) => p.name).join(', ')}); the verdict uses the highest-priority one, ${primary.name}.`);
  }

  if (primary.category === 'workspace') {
    reasons.push('Incoming mail goes to Google Workspace (MX points to Google).');
    reasons.push('Google says Google Workspace "Send as" and Gmail-to-Gmail aliases are not affected.');
    reasons.push('You are fine as long as you send from a Google account (the Workspace user, an alias of it, or another Gmail address).');
    return { level: LEVELS.NOT_AFFECTED, label: 'NOT AFFECTED (Google Workspace)', reasons };
  }

  if (primary.category === 'forwarder') {
    reasons.push(`Incoming mail is handled by ${primary.name}, a forwarding service with no mailbox of its own.`);
    reasons.push('Forwarding into Gmail keeps working. But replying as this address from Gmail needs Gmail\'s "Send mail as" with an external SMTP server, and that is what ends in January 2027.');
    if (googleInSpf) {
      reasons.push('SPF authorises Google (_spf.google.com) on a domain that is not on Google Workspace: the classic sign of "Send mail as" through smtp.gmail.com.');
    }
    return { level: LEVELS.VERY_LIKELY, label: LEVEL_LABELS['very-likely'], reasons };
  }

  // mailbox or unknown
  const gatewayToGoogle = primary.gateway && (googleInSpf || hasDkimFrom(a.dkim, 'Google Workspace'));
  if (gatewayToGoogle) {
    reasons.push(`Incoming mail passes through ${primary.name}, a filtering gateway; SPF/DKIM suggest Google Workspace behind it.`);
    reasons.push('If this address is a Google Workspace account you are not affected. Answer the questions below to confirm.');
    return { level: LEVELS.POSSIBLY, label: LEVEL_LABELS.possibly, reasons };
  }

  if (googleInSpf) {
    reasons.push(`Incoming mail goes to ${primary.name}, not Google Workspace.`);
    reasons.push('Yet SPF authorises Google (_spf.google.com). On a non-Workspace domain that usually means mail is sent through Gmail "Send mail as" (smtp.gmail.com), which ends in January 2027.');
    return { level: LEVELS.VERY_LIKELY, label: LEVEL_LABELS['very-likely'], reasons };
  }

  if (input.kind === 'consumer' || primary.consumer) {
    reasons.push(`This is a consumer ${primary.name} mailbox: a "third-party" (non-Google) account in the sense of Google's announcement.`);
    reasons.push('Affected only if you use it inside Gmail: "Send mail as" this address, fetch it with POP ("Check mail from other accounts") or Gmailify.');
    return { level: LEVELS.POSSIBLY, label: LEVEL_LABELS.possibly, reasons };
  }

  if (primary.category === 'mailbox') {
    reasons.push(`Incoming mail goes to a real mailbox at ${primary.name}, which has its own webmail, apps and IMAP/SMTP.`);
  } else {
    reasons.push(`Incoming mail goes to ${primary.name}${primary.gateway ? '' : ' (probably a hosting mailbox or your own server)'}.`);
  }
  reasons.push('You are affected only if you also use this mailbox inside Gmail: "Send mail as", POP fetching ("Check mail from other accounts") or Gmailify.');
  return { level: LEVELS.POSSIBLY, label: LEVEL_LABELS.possibly, reasons };
}

/**
 * Final verdict: DNS verdict refined by the self-check answers.
 * @param {object} audit
 * @param {{sendInGmail?: string, pullIntoGmail?: string, isWorkspace?: string}} [answers]
 */
export function computeVerdict(audit, answers = {}) {
  const base = baseVerdict(audit);
  const out = { ...base, reasons: base.reasons.slice(), base: base.level, refined: false };
  if (audit?.input?.kind === 'gmail') return out;

  const { sendInGmail, pullIntoGmail, isWorkspace } = answers || {};
  const mxIsGoogle = audit?.mx?.primary?.category === 'workspace';

  if (isWorkspace === 'yes') {
    out.refined = out.level !== LEVELS.NOT_AFFECTED;
    out.level = LEVELS.NOT_AFFECTED;
    out.label = 'NOT AFFECTED (Google Workspace)';
    out.reasons.push('You said this is a Google Workspace account or alias. Google says Workspace "Send as" is not affected.');
    if (!mxIsGoogle && audit?.mx?.status === 'ok') {
      out.reasons.push('Note: the MX records do not point to Google. Double-check that the address really is a Workspace user or alias and not an external address added under "Send mail as".');
    }
    return out;
  }

  if (sendInGmail === 'yes' || pullIntoGmail === 'yes') {
    const why = [];
    if (sendInGmail === 'yes') why.push('you send as this address inside Gmail');
    if (pullIntoGmail === 'yes') why.push('you pull this mailbox into Gmail with POP or Gmailify');
    if (mxIsGoogle && sendInGmail === 'yes' && pullIntoGmail !== 'yes') {
      out.refined = out.level !== LEVELS.POSSIBLY;
      out.level = LEVELS.POSSIBLY;
      out.label = LEVEL_LABELS.possibly;
      out.reasons.push('You send as this Workspace-hosted address from a separate Gmail account. Google says Workspace and Gmail-to-Gmail "Send as" are not affected, but the safest setup is to send from the Workspace account itself.');
      return out;
    }
    out.refined = out.level !== LEVELS.VERY_LIKELY;
    out.level = LEVELS.VERY_LIKELY;
    out.label = LEVEL_LABELS['very-likely'];
    out.reasons.push(`You said ${why.join(' and ')}. These are exactly the features Google ends for third-party addresses in January 2027.`);
    return out;
  }

  if (sendInGmail === 'no' && pullIntoGmail === 'no') {
    out.refined = out.level !== LEVELS.NOT_AFFECTED;
    out.level = LEVELS.NOT_AFFECTED;
    out.label = mxIsGoogle ? 'NOT AFFECTED (Google Workspace)' : 'NOT AFFECTED (no Gmail Send-as or POP use)';
    out.reasons.push('You do not send as this address from Gmail and do not pull it into Gmail. Plain forwarding into Gmail keeps working after January 2027.');
    return out;
  }

  return out;
}
