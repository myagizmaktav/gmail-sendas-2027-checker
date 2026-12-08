// UI layer: wires the pure lib modules to the page. All DNS data is treated
// as untrusted and rendered with textContent only (never innerHTML).

import { createResolver } from './lib/dns.js';
import { parseInput } from './lib/domain.js';
import { runAudit } from './lib/audit.js';
import { computeVerdict, SELF_CHECK_QUESTIONS } from './lib/verdict.js';
import { buildPlan } from './lib/plan.js';
import { toMarkdown } from './lib/report.js';
import { BULK_CHECK_URL, GOOGLE_CHANGE_URL, SPF_LOOKUP_LIMIT } from './lib/config.js';

const $ = (sel) => document.querySelector(sel);

const els = {
  form: $('#check-form'),
  input: $('#q'),
  button: $('#check-btn'),
  error: $('#q-error'),
  results: $('#results'),
  resultsTitle: $('#results-title'),
  status: $('#status'),
  body: $('#results-body'),
  bulk: $('#bulk-link'),
};

const state = { audit: null, answers: {}, running: false, runId: 0 };

/* ------------------------------------------------------------------ */
/* Tiny DOM helper                                                     */
/* ------------------------------------------------------------------ */

/**
 * h('div', {class: 'x', 'aria-label': 'y', onclick: fn}, 'text', childNode, [more])
 */
function h(tag, props, ...children) {
  const el = document.createElement(tag);
  if (props) {
    for (const [k, v] of Object.entries(props)) {
      if (v === null || v === undefined || v === false) continue;
      if (k === 'class') el.className = v;
      else if (k.startsWith('on') && typeof v === 'function') el.addEventListener(k.slice(2), v);
      else if (v === true) el.setAttribute(k, '');
      else el.setAttribute(k, String(v));
    }
  }
  append(el, children);
  return el;
}

function append(el, children) {
  for (const c of children.flat(Infinity)) {
    if (c === null || c === undefined || c === false) continue;
    el.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
  return el;
}

function extLink(url, text) {
  return h('a', { href: url, target: '_blank', rel: 'noopener' }, text || url);
}

let uid = 0;
const nextId = (p) => `${p}-${(uid += 1)}`;

/* ------------------------------------------------------------------ */
/* Clipboard / download                                                */
/* ------------------------------------------------------------------ */

async function copyText(text) {
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch {
    const ta = h('textarea', { class: 'visually-hidden', 'aria-hidden': 'true' });
    ta.value = text;
    document.body.append(ta);
    ta.select();
    let ok = false;
    try {
      ok = document.execCommand('copy');
    } catch {
      ok = false;
    }
    ta.remove();
    return ok;
  }
}

function copyButton(getText, label = 'Copy') {
  const btn = h('button', { type: 'button', class: 'btn btn-small' }, label);
  btn.addEventListener('click', async () => {
    const ok = await copyText(typeof getText === 'function' ? getText() : getText);
    btn.textContent = ok ? 'Copied' : 'Copy failed';
    announce(ok ? 'Copied to clipboard.' : 'Could not copy. Select the text manually.');
    setTimeout(() => {
      btn.textContent = label;
    }, 1800);
  });
  return btn;
}

function codeBlock(text, label) {
  return h('div', { class: 'code-row' }, h('code', { class: 'code-block' }, text), copyButton(text, label ? `Copy ${label}` : 'Copy'));
}

function announce(msg) {
  els.status.textContent = msg;
}

/* ------------------------------------------------------------------ */
/* Pills and cards                                                     */
/* ------------------------------------------------------------------ */

function pill(kind, text) {
  return h('span', { class: `pill pill-${kind}` }, text);
}

function card(title, statusPill, ...content) {
  const id = nextId('card');
  return h('section', { class: 'card', 'aria-labelledby': id }, h('header', { class: 'card-head' }, h('h3', { id }, title), statusPill), ...content);
}

function list(items, cls = 'bullets') {
  return items.length ? h('ul', { class: cls }, items.map((i) => h('li', null, i))) : null;
}

function issues(errors = [], warnings = []) {
  if (!errors.length && !warnings.length) return null;
  return h(
    'ul',
    { class: 'issues' },
    errors.map((e) => h('li', { class: 'issue issue-error' }, h('span', { class: 'issue-tag' }, 'Error'), ' ', e)),
    warnings.map((w) => h('li', { class: 'issue issue-warn' }, h('span', { class: 'issue-tag' }, 'Warning'), ' ', w)),
  );
}

const CATEGORY_TEXT = {
  forwarder: 'Forwarding service',
  workspace: 'Google Workspace',
  mailbox: 'Mailbox provider',
  unknown: 'Other / unknown',
};

/* ------------------------------------------------------------------ */
/* Sections                                                            */
/* ------------------------------------------------------------------ */

function renderVerdict(audit, verdict) {
  const subject = audit.input.email || audit.input.domain;
  const titleId = nextId('verdict');
  return h(
    'section',
    { class: `verdict verdict-${verdict.level}`, id: 'verdict-card', 'aria-labelledby': titleId },
    h('p', { class: 'verdict-for' }, 'Result for ', h('strong', null, subject)),
    h('h3', { id: titleId, class: 'verdict-badge' }, verdict.label),
    list(verdict.reasons, 'verdict-reasons'),
    verdict.refined ? h('p', { class: 'muted small' }, 'Refined by your self-check answers. Change them below to see the DNS-only verdict.') : null,
    h('p', { class: 'muted small' }, 'Based on public DNS records and ', extLink(GOOGLE_CHANGE_URL, "Google's announcement"), '. DNS cannot see your Gmail settings.'),
  );
}

function renderSelfCheck() {
  const titleId = nextId('selfcheck');
  const wrap = h(
    'section',
    { class: 'card selfcheck', 'aria-labelledby': titleId },
    h('header', { class: 'card-head' }, h('h3', { id: titleId }, 'Self-check: 3 quick questions'), pill('info', 'Optional')),
    h('p', { class: 'muted' }, 'DNS shows how mail reaches your domain, not how you use it in Gmail. Your answers stay on this page.'),
  );
  for (const q of SELF_CHECK_QUESTIONS) {
    const name = `q-${q.id}`;
    const helpId = nextId('help');
    const fs = h(
      'fieldset',
      { class: 'question', 'aria-describedby': helpId },
      h('legend', null, q.text),
      h('p', { class: 'muted small', id: helpId }, q.help),
      h(
        'div',
        { class: 'choices' },
        [
          ['yes', 'Yes'],
          ['no', 'No'],
          ['unsure', 'Not sure'],
        ].map(([value, label]) => {
          const id = nextId('opt');
          const input = h('input', { type: 'radio', name, id, value });
          if (state.answers[q.id] === value) input.checked = true;
          input.addEventListener('change', () => {
            state.answers[q.id] = value;
            refresh({ keepFocus: true });
          });
          return h('label', { class: 'choice', for: id }, input, h('span', null, label));
        }),
      ),
    );
    wrap.append(fs);
  }
  const reset = h('button', { type: 'button', class: 'btn btn-small btn-ghost' }, 'Clear answers');
  reset.addEventListener('click', () => {
    state.answers = {};
    refresh({ keepFocus: false });
    announce('Answers cleared. Showing the DNS-only verdict.');
  });
  wrap.append(h('div', { class: 'actions' }, reset));
  return wrap;
}

function renderMx(audit) {
  const mx = audit.mx;
  if (mx.status === 'error') return card('Receiving (MX)', pill('error', 'Lookup failed'), h('p', null, `MX lookup failed: ${mx.error}`));
  if (mx.status === 'null-mx') return card('Receiving (MX)', pill('info', 'Null MX'), h('p', null, 'This domain publishes a "null MX": it accepts no email.'));
  if (mx.status !== 'ok') return card('Receiving (MX)', pill('warn', 'No MX'), h('p', null, audit.domainStatus === 'nxdomain' ? 'The domain does not exist.' : 'No MX records found, so this domain does not receive email.'));
  const p = mx.primary;
  const kind = p.category === 'forwarder' ? 'bad' : p.category === 'workspace' ? 'good' : 'info';
  return card(
    'Receiving (MX)',
    pill(kind, CATEGORY_TEXT[p.category]),
    h('p', { class: 'lead-line' }, h('strong', null, p.name)),
    p.note ? h('p', { class: 'muted' }, p.note) : null,
    h(
      'div',
      { class: 'table-scroll' },
      h(
      'table',
      { class: 'records' },
      h('caption', { class: 'visually-hidden' }, 'MX records'),
      h('thead', null, h('tr', null, h('th', { scope: 'col' }, 'Priority'), h('th', { scope: 'col' }, 'Mail server'), h('th', { scope: 'col' }, 'Detected as'))),
      h(
        'tbody',
        null,
        mx.records.map((r) => h('tr', null, h('td', null, String(r.priority)), h('td', { class: 'mono wrap-anywhere' }, r.host), h('td', null, r.provider.name))),
      ),
      ),
    ),
    mx.mixed ? h('p', { class: 'muted small' }, 'MX records point to more than one provider; the lowest priority number receives mail first.') : null,
  );
}

function renderSpf(audit) {
  const spf = audit.spf;
  if (spf.status === 'missing') {
    return card('Sending (SPF)', pill('warn', 'Missing'), issues([], spf.warnings));
  }
  if (!spf.record) {
    return card('Sending (SPF)', pill('error', 'Lookup failed'), issues(spf.errors, spf.warnings));
  }
  const over = spf.lookups > SPF_LOOKUP_LIMIT;
  const status = spf.errors.length ? pill('error', 'Problems') : spf.warnings.length ? pill('warn', 'Check') : pill('good', 'OK');
  return card(
    'Sending (SPF)',
    status,
    codeBlock(spf.record, 'SPF'),
    h(
      'dl',
      { class: 'facts' },
      h('dt', null, 'DNS lookups'),
      h('dd', { class: over ? 'bad-text' : null }, `${spf.lookups}${spf.lookupsTruncated ? '+' : ''} of ${SPF_LOOKUP_LIMIT}`),
      h('dt', null, 'Ends with'),
      h('dd', { class: 'mono' }, spf.allQualifier ? `${spf.allQualifier}all` : 'no "all"'),
      h('dt', null, 'Authorised senders'),
      h('dd', null, spf.senders.length ? spf.senders.map((s) => s.name).join(', ') : spf.ownServers ? 'Own servers (a/mx) and IP ranges' : 'No known services recognised'),
    ),
    issues(spf.errors, spf.warnings),
  );
}

function renderDmarc(audit) {
  const d = audit.dmarc;
  if (d.status === 'missing') return card('DMARC', pill('warn', 'Missing'), issues([], d.warnings));
  if (!d.record) return card('DMARC', pill('error', 'Lookup failed'), issues(d.errors, []));
  const status = d.errors.length ? pill('error', 'Problems') : d.policy === 'none' ? pill('warn', 'p=none') : pill('good', `p=${d.policy}`);
  return card(
    'DMARC',
    status,
    codeBlock(d.record, 'DMARC'),
    h(
      'dl',
      { class: 'facts' },
      h('dt', null, 'Policy'),
      h('dd', null, `p=${d.policy ?? '?'}${d.subdomainPolicy ? `, sp=${d.subdomainPolicy}` : ''}`),
      h('dt', null, 'Aggregate reports'),
      h('dd', { class: 'mono wrap-anywhere' }, d.rua.length ? d.rua.join(', ') : 'none'),
    ),
    issues(d.errors, d.warnings),
  );
}

function renderDkim(audit) {
  const k = audit.dkim;
  const status = k.found.length ? pill('good', `${k.found.length} found`) : pill('info', 'None found');
  return card(
    'DKIM (common selectors)',
    status,
    k.found.length
      ? h(
          'ul',
          { class: 'bullets' },
          k.found.map((f) => h('li', null, h('code', null, `${f.selector}._domainkey`), ` ${f.provider}`, f.bits ? h('span', { class: 'muted' }, ` (RSA ~${f.bits}-bit)`) : null)),
        )
      : h('p', null, `None of ${k.checked} common selectors are published.`),
    k.wildcard ? h('p', { class: 'muted small' }, k.wildcard.revokesAll ? 'A wildcard record revokes all other selectors (an anti-spoofing setting).' : 'A wildcard *._domainkey record exists.') : null,
    issues([], k.warnings),
    h('p', { class: 'muted small' }, k.note),
    k.failed ? h('p', { class: 'muted small' }, `${k.failed} selector lookups failed.`) : null,
  );
}

function dnsTable(rows) {
  if (!rows?.length) return null;
  return h(
    'div',
    { class: 'table-scroll' },
    h(
      'table',
      { class: 'records dns-table' },
      h('caption', { class: 'visually-hidden' }, 'DNS changes'),
      h('thead', null, h('tr', null, h('th', { scope: 'col' }, 'Action'), h('th', { scope: 'col' }, 'Type'), h('th', { scope: 'col' }, 'Name'), h('th', { scope: 'col' }, 'Value'))),
      h(
        'tbody',
        null,
        rows.map((r) =>
          h(
            'tr',
            null,
            h('td', { 'data-label': 'Action' }, pill(r.action === 'replace' ? 'warn' : 'info', r.action)),
            h('td', { class: 'mono', 'data-label': 'Type' }, r.type),
            h('td', { class: 'mono wrap-anywhere', 'data-label': 'Name' }, r.name),
            h('td', { 'data-label': 'Value' }, h('span', { class: 'mono wrap-anywhere' }, r.value), r.note ? h('span', { class: 'cell-note' }, r.note) : null),
          ),
        ),
      ),
    ),
  );
}

function renderRelay(r, open) {
  const d = h(
    'details',
    { class: 'subcard', open },
    h('summary', null, h('span', { class: 'summary-title' }, r.name), ' ', pill('info', r.costLabel)),
    r.costNote ? h('p', { class: 'muted' }, r.costNote) : null,
    h('dl', { class: 'facts' }, h('dt', null, 'SMTP'), h('dd', null, r.smtp), h('dt', null, 'DKIM'), h('dd', null, r.dkim), h('dt', null, 'DMARC'), h('dd', null, r.dmarc)),
  );
  if (r.spf?.changed) {
    d.append(h('p', null, h('strong', null, 'Suggested SPF record'), ` (about ${r.spf.lookupsAfter} of ${SPF_LOOKUP_LIMIT} lookups):`), codeBlock(r.spf.record, 'SPF'));
    if (r.spfNote) d.append(h('p', { class: 'muted small' }, r.spfNote));
    if (r.spf.warnings.length) d.append(issues([], r.spf.warnings));
  } else if (r.spf && !r.spf.changed) {
    d.append(h('p', null, r.spf.warnings.join(' ')));
  } else {
    d.append(h('p', null, h('strong', null, 'SPF: '), r.spfNote));
  }
  const extraRows = r.dns.filter((row) => row.type === 'TXT' && row.name.startsWith('_dmarc'));
  if (extraRows.length) d.append(dnsTable(extraRows));
  d.append(h('p', { class: 'links' }, extLink(r.setupUrl || r.docsUrl, 'Setup docs'), r.setupUrl ? [' · ', extLink(r.docsUrl, 'SMTP docs')] : null, ' · ', extLink(r.pricingUrl, 'Pricing (check current price)')));
  return d;
}

function renderProvider(p) {
  return h(
    'details',
    { class: 'subcard' },
    h('summary', null, h('span', { class: 'summary-title' }, p.name), ' ', pill('info', p.costLabel)),
    p.costNote ? h('p', { class: 'muted' }, p.costNote) : null,
    dnsTable(p.dns),
    p.spfWarnings?.length ? issues([], p.spfWarnings) : null,
    h('p', { class: 'links' }, extLink(p.docsUrl, 'Setup docs'), ' · ', extLink(p.pricingUrl, 'Pricing (check current price)')),
  );
}

function renderOption(o) {
  const titleId = nextId('opt');
  const el = h(
    'article',
    { class: `option${o.recommended ? ' option-recommended' : ''}${o.disabled ? ' option-disabled' : ''}`, 'aria-labelledby': titleId },
    h(
      'header',
      { class: 'option-head' },
      h('span', { class: 'option-rank', 'aria-hidden': 'true' }, String(o.rank)),
      h('div', null, h('h4', { id: titleId }, h('span', { class: 'visually-hidden' }, `Option ${o.rank}: `), o.title), h('p', { class: 'option-meta' }, o.recommended ? pill('good', 'Recommended') : null, ' ', pill('info', o.costLabel))),
    ),
    h('p', null, o.summary),
    h('h5', null, 'What changes'),
    list(o.whatChanges),
    o.steps?.length ? [h('h5', null, 'Steps'), h('ol', { class: 'steps' }, o.steps.map((s) => h('li', null, s)))] : null,
    o.dns?.length ? [h('h5', null, 'DNS changes'), dnsTable(o.dns)] : null,
  );
  if (o.relays?.length) {
    el.append(h('h5', null, 'Pick an SMTP relay'));
    o.relays.forEach((r, i) => el.append(renderRelay(r, i === 0)));
  }
  if (o.providers?.length) {
    el.append(h('h5', null, 'Mailbox providers'));
    o.providers.forEach((p) => el.append(renderProvider(p)));
  }
  if (o.links?.length) el.append(h('p', { class: 'links' }, o.links.map((l, i) => [i ? ' · ' : null, extLink(l.url, l.label)])));
  return el;
}

function renderPlan(plan) {
  const titleId = nextId('plan');
  return h(
    'section',
    { class: 'plan', 'aria-labelledby': titleId },
    h('h3', { id: titleId }, plan.title),
    h('p', null, plan.intro),
    plan.options.map(renderOption),
    plan.hygiene?.length ? h('div', { class: 'callout' }, h('h4', null, 'Also recommended'), list(plan.hygiene)) : null,
  );
}

function shareUrl(domain) {
  const u = new URL(window.location.href);
  u.search = `?d=${encodeURIComponent(domain)}`;
  u.hash = '';
  return u.toString();
}

function renderReport(audit, verdict, plan) {
  const md = () => toMarkdown(audit, verdict, plan, state.answers, { shareUrl: shareUrl(audit.input.domain) });
  const download = h('button', { type: 'button', class: 'btn btn-small' }, 'Download .md');
  download.addEventListener('click', () => {
    const blob = new Blob([md()], { type: 'text/markdown;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = h('a', { href: url, download: `gmail-sendas-2027-${audit.input.domain}.md` });
    document.body.append(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  });
  const titleId = nextId('report');
  return h(
    'section',
    { class: 'card report', 'aria-labelledby': titleId },
    h('header', { class: 'card-head' }, h('h3', { id: titleId }, 'Share or save this report')),
    h('p', { class: 'muted' }, 'The share link contains only the domain, never the part before "@".'),
    h('div', { class: 'actions' }, copyButton(md, 'Copy report (Markdown)'), copyButton(() => shareUrl(audit.input.domain), 'Copy share link'), download),
    h('details', { class: 'subcard' }, h('summary', null, 'Preview Markdown'), h('pre', { class: 'md-preview' }, md())),
  );
}

/* ------------------------------------------------------------------ */
/* Flow                                                                */
/* ------------------------------------------------------------------ */

function refresh({ keepFocus } = {}) {
  const audit = state.audit;
  if (!audit) return;
  const active = document.activeElement;
  const activeId = keepFocus && active?.id ? active.id : null;
  const activeName = keepFocus && active?.name ? `${active.name}|${active.value}` : null;
  const verdict = computeVerdict(audit, state.answers);
  const plan = buildPlan(audit, verdict, { relayLookups: audit.relayLookups });
  const frag = document.createDocumentFragment();
  append(frag, [
    renderVerdict(audit, verdict),
    audit.input.kind === 'gmail' ? null : renderSelfCheck(),
    h('h3', { class: 'section-title' }, 'DNS findings'),
    h('div', { class: 'grid' }, renderMx(audit), renderSpf(audit), renderDmarc(audit), renderDkim(audit)),
    renderPlan(plan),
    renderReport(audit, verdict, plan),
  ]);
  els.body.replaceChildren(frag);
  if (activeName) {
    const [name, value] = activeName.split('|');
    const again = els.body.querySelector(`input[name="${CSS.escape(name)}"][value="${CSS.escape(value)}"]`);
    again?.focus();
    announce(`Verdict updated: ${verdict.label}.`);
  } else if (activeId) {
    document.getElementById(activeId)?.focus();
  }
  return verdict;
}

function showError(msg) {
  els.error.textContent = msg;
  els.error.hidden = false;
  els.input.setAttribute('aria-invalid', 'true');
}

function clearError() {
  els.error.textContent = '';
  els.error.hidden = true;
  els.input.removeAttribute('aria-invalid');
}

async function check(raw, { updateUrl = true } = {}) {
  const parsed = parseInput(raw);
  if (!parsed.ok) {
    showError(parsed.error);
    els.input.focus();
    return;
  }
  clearError();
  const runId = (state.runId += 1);
  state.running = true;
  state.answers = {};
  els.button.disabled = true;
  els.button.textContent = 'Checking…';
  els.results.hidden = false;
  els.results.setAttribute('aria-busy', 'true');
  els.body.replaceChildren(h('div', { class: 'loading' }, h('span', { class: 'spinner', 'aria-hidden': 'true' }), h('span', null, `Checking ${parsed.domain}…`)));
  announce(`Checking ${parsed.domain}…`);
  if (updateUrl) {
    const u = new URL(window.location.href);
    u.search = `?d=${encodeURIComponent(parsed.domain)}`;
    u.hash = '';
    history.replaceState(null, '', u);
  }
  document.title = `${parsed.domain}: Gmail Send-As 2027 Checker`;
  const started = performance.now();
  try {
    const resolver = createResolver();
    const audit = await runAudit(raw, resolver, {
      onProgress: (step) => {
        if (runId === state.runId) announce(`${step}…`);
      },
    });
    if (runId !== state.runId) return; // a newer check started
    if (!audit.ok) {
      showError(audit.error);
      els.results.hidden = true;
      return;
    }
    state.audit = audit;
    const verdict = refresh();
    const secs = ((performance.now() - started) / 1000).toFixed(1);
    announce(`Done: ${verdict.label} for ${audit.input.domain}. ${audit.queryCount} DNS queries in ${secs} s.`);
    els.resultsTitle.textContent = `Results for ${audit.input.domain}`;
    els.resultsTitle.focus({ preventScroll: true });
    els.results.scrollIntoView({ behavior: matchMedia('(prefers-reduced-motion: reduce)').matches ? 'auto' : 'smooth', block: 'start' });
  } catch (err) {
    if (runId !== state.runId) return;
    els.body.replaceChildren(h('p', { class: 'callout callout-error' }, `Something went wrong: ${err?.message || err}. Please try again.`));
    announce('The check failed. Please try again.');
  } finally {
    if (runId === state.runId) {
      state.running = false;
      els.button.disabled = false;
      els.button.textContent = 'Check';
      els.results.removeAttribute('aria-busy');
    }
  }
}

function init() {
  if (els.bulk && BULK_CHECK_URL) els.bulk.setAttribute('href', BULK_CHECK_URL);
  els.form.addEventListener('submit', (e) => {
    e.preventDefault();
    check(els.input.value);
  });
  els.input.addEventListener('input', () => {
    if (!els.error.hidden) clearError();
  });
  const d = new URLSearchParams(window.location.search).get('d');
  if (d) {
    els.input.value = d;
    check(d, { updateUrl: true });
  }
}

init();
