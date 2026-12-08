# Gmail Send-As 2027 Checker

A fully static, in-browser tool that tells you whether an email address or
domain is affected by Gmail ending third-party **"Send as"**, **Gmailify** and
**POP fetching** in January 2027, and builds a personalised migration plan.

![Desktop screenshot](docs/screenshots/desktop-1280-home.png)

## Why

Google's help article
[Learn about changes to third-party email account support in Gmail](https://support.google.com/mail/answer/17101213)
says that starting **January 2027** Gmail ends:

1. **"Send as"** for third-party addresses (sending from a non-Google address inside Gmail),
2. **Gmailify**,
3. **POP fetching** ("Check mail from other accounts") on the web.

Announcements began in Q3 2026; new third-party "Send as" setups are already
being restricted while existing ones keep working during the transition.
**Not affected:** Gmail-to-Gmail aliases and Google Workspace "Send as", IMAP/SMTP
access to Gmail from other apps, and messages already imported.

A very common affected setup is a custom domain that receives through a
forwarder (Cloudflare Email Routing, ImprovMX, Forward Email, Namecheap or
Porkbun forwarding) into a personal Gmail, and sends with Gmail
"Send mail as" through an SMTP server. A custom-domain address that is not on
Google Workspace is not a Gmail/Workspace address, so the tool reports it as
"very likely affected" and cites Google's page.

## How it works

Everything runs in the browser. The page queries public DNS over
**DNS-over-HTTPS (JSON)**: `https://cloudflare-dns.com/dns-query`
(`accept: application/dns-json`) with `https://dns.google/resolve` as a
fallback, with per-query timeouts, in parallel, and cached per check.

| Step | What it does | Module |
|---|---|---|
| Input | Accepts an email, domain, `@domain`, `mailto:` or URL; IDN to punycode | `public/lib/domain.js` |
| DNS | DoH client, fallback on network error / timeout / SERVFAIL, TXT string joining | `public/lib/dns.js` |
| Receiving | MX provider table (~40 providers) classified as `forwarder`, `workspace`, `mailbox` or `unknown`; null MX; security gateways | `public/lib/mx.js` |
| Sending | SPF parsing, recognised senders, **recursive DNS-lookup counting** against the 10-lookup limit, void lookups, loops, `+all`/`?all`, multiple records | `public/lib/spf.js` |
| DMARC | `_dmarc` record, `p=`, `sp=`, `pct=`, `rua=` | `public/lib/dmarc.js` |
| DKIM | 25 common selectors probed in parallel, provider hints from CNAME targets, wildcard detection via a random canary selector, weak/revoked keys | `public/lib/dkim.js` |
| Verdict | `NOT AFFECTED`, `VERY LIKELY AFFECTED`, `POSSIBLY AFFECTED`, `CANNOT TELL`, refined by a 3-question self-check | `public/lib/verdict.js` |
| Plan | Ranked options (relay + mail client, mailbox provider, Google Workspace, Gmail mobile app), cost class, exact DNS rows, **merged SPF record** with lookup estimate | `public/lib/plan.js`, `public/lib/providers.js` |
| Report | Copyable Markdown report and a share link `?d=example.com` (domain only) | `public/lib/report.js` |

The `public/lib/*.js` modules are pure ES modules with no DOM access, so they
can be reused from Node (for example in a bulk-audit tool):

```js
import { createResolver } from './public/lib/dns.js';
import { runAudit, evaluate } from './public/lib/audit.js';

const audit = await runAudit('example.com', createResolver());
const { verdict, plan } = evaluate(audit, { sendInGmail: 'yes' });
console.log(verdict.label);
```

Prices are deliberately not hard-coded: each provider links to its own pricing
page and is labelled with a cost class (free / free tier / low / paid).

## Privacy

- Runs entirely in the browser; there is no backend.
- Only public DNS records are queried, through public DoH resolvers. The part
  of an address before `@` is never sent anywhere and never put in the URL.
- No analytics, no cookies, no third-party scripts, styles or fonts.
- A strict Content-Security-Policy (`public/_headers`) allows network requests
  only to `cloudflare-dns.com` and `dns.google`.

## Project layout

```
public/            static site (deploy this directory)
  index.html       content, SEO, FAQPage + WebApplication JSON-LD
  app.js           UI (DOM rendering, self-check, copy/share)
  styles.css       light/dark, responsive, no external assets
  lib/             pure detection modules (no DOM)
  _headers         CSP and security headers for Cloudflare Pages
  robots.txt, sitemap.xml, favicon.svg, assets/og.svg, assets/og.png
test/              node --test unit tests (mock DNS resolver)
scripts/
  live-check.mjs   run the lib against real DNS for known domains
  serve.mjs        local static server that applies public/_headers
  e2e.mjs          Playwright browser checks + screenshots
  render-og.mjs    render assets/og.svg to og.png
docs/screenshots/  screenshots produced by e2e.mjs
```

## Local development

No build step and no runtime dependencies. Node 20+ for tests and scripts.

```sh
node scripts/serve.mjs 8787        # http://localhost:8787/ (applies _headers/CSP)
# or: python3 -m http.server 8787 --directory public
```

Open `http://localhost:8787/?d=example.com` to auto-run a check.

## Tests

```sh
npm test                           # node --test test/
node scripts/live-check.mjs        # real DNS, known domains, exits 1 on mismatch
node scripts/live-check.mjs example.com you@other.org
```

Browser checks and screenshots need Playwright with Chromium installed
somewhere on the machine (it is not a dependency of the site):

```sh
NODE_PATH=/path/to/node_modules node scripts/e2e.mjs
NODE_PATH=/path/to/node_modules node scripts/render-og.mjs
```

`e2e.mjs` serves `public/` with the production headers, fails on any console
error or CSP violation, runs checks for several domains through the UI,
exercises the self-check, `?d=` auto-run and keyboard use, and writes
desktop (1280) and mobile (390) screenshots to `docs/screenshots/`.

## Deploying to Cloudflare Pages

- Framework preset: none. Build command: none (leave empty).
- Build output directory: **`public`**.
- `public/_headers` is picked up automatically by Pages.
- After choosing the final domain, update `SITE_URL` in `public/lib/config.js`,
  the canonical/OG URLs in `public/index.html`, `public/robots.txt` and
  `public/sitemap.xml` (search for `gmail-sendas-2027.pages.dev`).
- The "bulk-check many domains" footer link comes from `BULK_CHECK_URL` in
  `public/lib/config.js` (currently `#bulk`).

## Disclaimer

Not affiliated with Google. Gmail and Google Workspace are trademarks of
Google LLC. The tool reads public DNS records and cannot see Gmail settings;
always confirm with Google's announcement.

## License

MIT, see [LICENSE](LICENSE).
