# Gmail Send-As 2027 Checker — Bulk Domain Audit for Gmail's January 2027 "Send mail as", Gmailify & POP Shutdown (MX, SPF, DKIM, DMARC)

<p align="center">
  <a href="https://apify.com/myagizm/gmail-send-as-2027-checker"><img src="https://img.shields.io/badge/Apify-Actor-00b96b?logo=apify&logoColor=white" alt="Apify Actor"></a>
  <img src="https://img.shields.io/badge/Gmail-Send%20As%202027-EA4335?logo=gmail&logoColor=white" alt="Gmail Send-As 2027">
  <img src="https://img.shields.io/badge/Bulk-up%20to%205%2C000%20per%20run-4285F4" alt="Up to 5,000 domains per run">
  <img src="https://img.shields.io/badge/DNS%20only-MX%20%C2%B7%20SPF%20%C2%B7%20DKIM%20%C2%B7%20DMARC-34A853" alt="DNS only">
  <img src="https://img.shields.io/badge/No%20Login-needed-blue" alt="No login needed">
  <img src="https://img.shields.io/badge/Pricing-%242%20per%201%2C000%20domains-success" alt="$2 per 1,000 domains">
  <img src="https://img.shields.io/badge/MCP-ready-8A2BE2" alt="MCP ready">
  <a href="https://gmail-sendas-2027.pages.dev/"><img src="https://img.shields.io/badge/Free%20web%20tool-one%20domain-FBBC05" alt="Free web tool"></a>
</p>

**Find every domain that will break when Gmail ends "Send mail as" for third-party addresses in January 2027.** The Gmail Send-As 2027 Checker is a **bulk domain audit** that reads only **public DNS** — **MX, SPF (with recursive include lookups and the 10-lookup limit), DMARC, ~25 common DKIM selectors and NS** — for up to **5,000 domains or email addresses per run**. For each one it identifies the **receiving mail provider** (nearly 40 receiving providers: **Cloudflare Email Routing, ImprovMX, Forward Email, Namecheap and Porkbun forwarding, SimpleLogin, Google Workspace, Microsoft 365, Fastmail, Proton, Zoho, iCloud** and more), lists the **sending services in SPF**, returns a clear **verdict (NOT AFFECTED / VERY LIKELY AFFECTED / POSSIBLY AFFECTED / CANNOT TELL)**, a **ranked migration plan**, a **suggested SMTP relay with a merged SPF record**, and a **full Markdown report per domain**. Built for **MSPs, IT admins, web and hosting agencies, registrars, email-forwarding and SMTP-relay providers, deliverability consultants and SaaS teams** who need to know *which of their domains and customers* are hit by the **Gmail Send-As shutdown, the end of Gmailify and the end of POP fetching** — before their users notice.

> **Check your first domains in under a minute.** Paste a list of domains or email addresses, click Start, and filter the results by verdict.

This actor is the bulk companion of the free, open-source web tool **[gmail-sendas-2027.pages.dev](https://gmail-sendas-2027.pages.dev/)** (one domain at a time, runs in your browser — source on [GitHub](https://github.com/myagizmaktav/gmail-sendas-2027-checker)). Same checks, same verdict logic, but for hundreds or thousands of domains at once, with structured output you can export to CSV, Excel, JSON or your CRM.

---

## Table of contents

- [What does it do?](#what-does-it-do)
- [Who uses it?](#who-uses-it)
- [What changes in January 2027](#what-changes-in-january-2027)
- [What data do you get?](#what-data-do-you-get)
- [Verdict levels](#verdict-levels)
- [How to use it](#how-to-use-it)
- [Input example](#input-example)
- [Output example](#output-example)
- [Accuracy and limitations](#accuracy-and-limitations)
- [Pricing](#pricing)
- [Tips](#tips)
- [Want other website/email data?](#want-other-websiteemail-data)
- [Use it from AI agents (MCP)](#use-it-from-ai-agents-mcp)
- [Integrations and API](#integrations-and-api)
- [Support](#support)
- [FAQ](#faq)
- [Related searches](#related-searches)
- [Disclaimer](#disclaimer)
- [Resources](#resources)
- [中文说明](#中文说明)

---

## What does it do?

- ✅ **Bulk check up to 5,000 domains or email addresses per run** (Apify free plan: 25 per run). Mix `example.com` and `you@example.com` freely; duplicates are removed automatically.
- ✅ **Gives a verdict per domain** for Gmail's January 2027 change: NOT AFFECTED, VERY LIKELY AFFECTED, POSSIBLY AFFECTED or CANNOT TELL — with plain-English reasons.
- ✅ **Identifies the receiving provider from MX** across nearly 40 known providers and classifies it as `forwarder`, `workspace`, `mailbox` or `unknown`.
- ✅ **Detects email forwarders** that are the most-affected setup: Cloudflare Email Routing, ImprovMX, Forward Email, registrar forwarding (Namecheap, Porkbun), SimpleLogin and others.
- ✅ **Parses SPF fully**: follows `include:` records recursively, counts DNS lookups against the **10-lookup limit**, lists recognised sending services and reports issues.
- ✅ **Reads DMARC**: policy (`none` / `quarantine` / `reject`), full record and issues.
- ✅ **Probes ~25 common DKIM selectors** with wildcard detection, so a catch-all DNS zone does not create fake hits.
- ✅ **Reads nameservers** and flags whether the domain is on Cloudflare DNS.
- ✅ **Builds a ranked migration plan** for affected domains: keep the forwarder and send through an SMTP relay from a mail client; move to a full mailbox provider; move to Google Workspace; or use the Gmail mobile app with IMAP/SMTP.
- ✅ **Suggests an SMTP relay and a merged SPF record** where one applies, so the fix does not break existing senders.
- ✅ **Writes a full Markdown report per domain** (`reportMarkdown`) you can paste into a ticket, email or wiki.
- ✅ **Links each domain to the free web tool** (`checkerUrl`), pre-filled, so a client can open their personal plan in one click.
- ✅ **`onlyAffected` filter** to output only the affected rows for an outreach or remediation list; every domain is still counted in the run's `SUMMARY` record.
- ✅ **Fast and light**: DNS only, about 8 domains in parallel, typically under a second per domain. No browser, no login, no mailbox access.
- ✅ **Fair billing**: invalid entries get a row with status `invalid_input` and are **not billed**.

## Who uses it?

| Who | What they do with it |
|---|---|
| **MSPs and IT admins** | Audit every client domain in one run, find the ones that reply from Gmail through a forwarder, and schedule the migration before January 2027. |
| **Web and hosting agencies** | Check all the small-business domains they launched with free forwarding (Cloudflare Email Routing, registrar forwarding) and offer a fix. |
| **Registrars and email-forwarding providers** | Find which customers forward into Gmail and reply with "Send mail as", then inform them proactively. |
| **SMTP-relay providers** | Identify domains that will need an outbound relay for their mail client — exactly the setup a relay solves. |
| **Deliverability consultants** | Get MX, SPF lookup count, DMARC policy and DKIM selectors for a whole portfolio, plus the Gmail 2027 verdict, in one table. |
| **SaaS teams** | Audit customer sending domains to predict support tickets and update onboarding docs. |
| **Sales teams for mailbox providers** | Build lead lists of affected domains (forwarder + Gmail reply setup) that will need a real mailbox. |

## What changes in January 2027

Google announced (see the official help article: **[support.google.com/mail/answer/17101213](https://support.google.com/mail/answer/17101213)**) that starting **January 2027** Gmail ends three features on the web:

1. **"Send mail as" for third-party addresses** — replying in Gmail as `you@yourdomain.com` through an external SMTP server.
2. **Gmailify** — the link that gave non-Gmail accounts Gmail features.
3. **POP fetching ("Check mail from other accounts")** in Gmail on the web.

Announcements began in Q3 2026. **Existing setups keep working during the transition, but new third-party "Send as" setups are already restricted.**

**Not affected:** other Gmail addresses used with "Send as", and Google Workspace aliases / "Send as". **Auto-forwarding from a third-party provider into Gmail keeps working**, and **IMAP/SMTP access to Gmail from other apps remains.**

**The most-affected setup** is a custom domain that receives mail through a forwarder — Cloudflare Email Routing, ImprovMX, Forward Email, registrar forwarding such as Namecheap or Porkbun, SimpleLogin — and replies from Gmail with "Send mail as". Incoming mail will still arrive; replying *as* the custom address from Gmail on the web is what stops. That is exactly the pattern this actor looks for in DNS.

## What data do you get?

One dataset row per input. Fields present on **every** row:

| Field | Type | Description |
|---|---|---|
| `input` | string | The entry exactly as you gave it (domain or email address). |
| `status` | string | `ok` for a completed check, `invalid_input` for an entry that is not a domain or email address (not billed), `error` if the check could not be completed. |

Fields present **when the check completed** (`status: "ok"`):

| Field | Type | Description |
|---|---|---|
| `domain` | string | The domain that was checked (taken from the email address if you gave one). |
| `email` | string \| null | The email address, if the input was one. |
| `verdict` | string | Human-readable verdict, e.g. `VERY LIKELY AFFECTED` or `NOT AFFECTED (Google Workspace)`. |
| `verdictLevel` | string | Stable key for filtering: `not-affected`, `very-likely`, `possibly`, `cannot-tell`. |
| `reasons` | string[] | Plain-English reasons behind the verdict. |
| `receivingProvider` | string \| null | Detected receiving provider from MX (e.g. `Cloudflare Email Routing`, `Microsoft 365`). |
| `receivingType` | string \| null | `forwarder`, `workspace`, `mailbox`, `unknown` or `none` (no usable MX). |
| `mxHosts` | string[] | MX hostnames. |
| `onCloudflareDns` | boolean | Whether the domain's nameservers are Cloudflare. |
| `nameservers` | string[] | NS records. |
| `spfRecord` | string \| null | The domain's SPF record. |
| `spfSenders` | string[] | Sending services recognised in SPF (including nested includes). |
| `spfLookups` | number \| null | DNS lookups SPF needs (the limit is 10). |
| `spfIssues` | string[] | SPF errors and warnings (e.g. too many lookups, multiple records). |
| `dmarcPolicy` | string \| null | `none`, `quarantine` or `reject`. |
| `dmarcRecord` | string \| null | The full DMARC record. |
| `dmarcIssues` | string[] | DMARC errors and warnings. |
| `dkimSelectorsFound` | string[] | DKIM selectors found among ~25 common ones, with the provider when known. |
| `recommendedOption` | string \| null | The top-ranked migration option. |
| `migrationOptions` | string[] | All migration options, ranked. |
| `suggestedRelay` | string \| null | A suggested SMTP relay for sending from a mail client. |
| `suggestedSpfRecord` | string \| null | A merged SPF record including the suggested relay, when a change is needed. |
| `checkerUrl` | string | Link to the free web tool pre-filled for this domain. |
| `reportMarkdown` | string | Full Markdown report for this domain. |
| `checkedAt` | string | ISO 8601 timestamp of the check. |

Fields present **when something went wrong** (`status: "invalid_input"` or `"error"`):

| Field | Type | Description |
|---|---|---|
| `errorMessage` | string | Why the entry could not be checked. |

**Run summary.** The run's key-value store also gets a `SUMMARY` record: `{ "checked": <n>, "failed": <n>, "verdicts": { "<verdict>": <count>, ... } }`. It counts every checked domain, including the ones hidden by `onlyAffected`.

## Verdict levels

| Verdict | `verdictLevel` | What it means | Typical DNS pattern |
|---|---|---|---|
| **NOT AFFECTED** | `not-affected` | The change does not apply: Google Workspace domain or a Gmail address. | MX points to Google; or the input is `@gmail.com`. |
| **VERY LIKELY AFFECTED** | `very-likely` | The domain receives through a forwarder with no mailbox of its own, so replying as this address from Gmail depends on "Send mail as" — which ends. Also given when a non-Workspace domain authorises Google in SPF, the classic sign of sending through Gmail's SMTP. | MX at Cloudflare Email Routing, ImprovMX, Forward Email, registrar forwarding, SimpleLogin…; or a non-Google MX plus `include:_spf.google.com`. |
| **POSSIBLY AFFECTED** | `possibly` | The domain has a real mailbox elsewhere (hosting, Microsoft 365, Fastmail, Zoho…) or is a consumer mailbox (Outlook.com, Yahoo…). Affected only if that mailbox is also used inside Gmail via "Send mail as", POP fetching or Gmailify. | MX at a mailbox provider, a filtering gateway or an unknown host, without Google in SPF. |
| **CANNOT TELL** | `cannot-tell` | DNS cannot answer the question: domain does not exist, has no MX or a null MX, or lookups failed. | NXDOMAIN, null MX, no MX, resolver error. |

## How to use it

1. Open the actor on Apify and go to the **Input** tab.
2. Paste your **domains or email addresses** into "Domains or email addresses", one per line (`example.com` or `you@example.com`).
3. Optional: turn on **"Only output affected domains"** (`onlyAffected`) if you only want the rows that need action.
4. Click **Start**. Most runs of a few hundred domains finish in minutes.
5. Open the **Output** tab. Filter or sort by `verdictLevel`, `receivingType` or `receivingProvider`.
6. Export to **CSV, Excel, JSON or XML**, or pull the results through the API.
7. Send each affected client their `checkerUrl` or paste their `reportMarkdown` into your ticket system.

## Input example

```json
{"domains":["sindresorhus.com","jvns.ca","you@example.com"],"onlyAffected":false}
```

| Field | Type | Required | Description |
|---|---|---|---|
| `domains` | array of strings | yes | Domains or email addresses, one per item. Up to 5,000 per run (25 on the Apify free plan). |
| `onlyAffected` | boolean | no (default `false`) | Write only VERY LIKELY AFFECTED and POSSIBLY AFFECTED rows to the dataset. Every domain is still checked, billed and counted in `SUMMARY`. |

## Output example

A real row for `sindresorhus.com` (the `reportMarkdown` value is shortened here):

```json
{
  "input": "sindresorhus.com",
  "domain": "sindresorhus.com",
  "email": null,
  "verdict": "VERY LIKELY AFFECTED",
  "verdictLevel": "very-likely",
  "reasons": [
    "Incoming mail is handled by Cloudflare Email Routing, a forwarding service with no mailbox of its own.",
    "Forwarding into Gmail keeps working. But replying as this address from Gmail needs Gmail's \"Send mail as\" with an external SMTP server, and that is what ends in January 2027."
  ],
  "receivingProvider": "Cloudflare Email Routing",
  "receivingType": "forwarder",
  "mxHosts": [
    "route3.mx.cloudflare.net",
    "route1.mx.cloudflare.net",
    "route2.mx.cloudflare.net"
  ],
  "onCloudflareDns": true,
  "nameservers": [
    "charles.ns.cloudflare.com",
    "rachel.ns.cloudflare.com"
  ],
  "spfRecord": "v=spf1 include:_spf.mx.cloudflare.net ~all",
  "spfSenders": [
    "Cloudflare Email Routing / Email Service"
  ],
  "spfLookups": 1,
  "spfIssues": [],
  "dmarcPolicy": "reject",
  "dmarcRecord": "v=DMARC1; p=reject; sp=reject; adkim=s; aspf=s; rua=mailto:6b780e7448654f8d9d751511fad9d398@dmarc-reports.cloudflare.net;",
  "dmarcIssues": [],
  "dkimSelectorsFound": [
    "cf2024-1 (Cloudflare Email Routing)"
  ],
  "recommendedOption": "Keep receiving with Cloudflare Email Routing; send from a mail client through an SMTP relay",
  "migrationOptions": [
    "Keep receiving with Cloudflare Email Routing; send from a mail client through an SMTP relay",
    "Move the address to a full mailbox provider",
    "Move the domain to Google Workspace",
    "Use the Gmail mobile app with the account added via IMAP/SMTP"
  ],
  "suggestedRelay": "Cloudflare Email Service (Email Sending)",
  "suggestedSpfRecord": null,
  "checkerUrl": "https://gmail-sendas-2027.pages.dev/?d=sindresorhus.com",
  "reportMarkdown": "# Gmail Send-As 2027 check: sindresorhus.com\n\nChecked: 2026-12-08T16:06:59.386Z  \nVerdict: **VERY LIKELY AFFECTED**\n\n- Incoming mail is handled by Cloudflare Email Routing, a forwarding service with no mailbox of its own.\n- Forwarding into Gmail keeps working. But replying as this address from Gmail needs Gmail's \"Send mail as\" with an external SMTP server, and that is what ends in January 2027.\n\n## Receiving (MX)\nProvider: **Cloudflare Email Routing** (forwarder)\n\n| Priority | Host | Detected |\n|---|---|---|\n| 8 | route3.mx.cloudflare.net | Cloudflare Email Routing |\n| 69 | route1.mx.cloudfla\u2026",
  "checkedAt": "2026-12-08T16:06:59.386Z",
  "status": "ok"
}
```

## Accuracy and limitations

- **DNS cannot see how someone actually uses Gmail.** A forwarder MX plus no mailbox is a strong signal that the owner reads and replies in Gmail, but it is not proof. Treat the verdict as a strong signal, not a certainty, and confirm with the owner before acting.
- **Domains that recently left Google Workspace** may still have a Google `include:` in SPF, which can produce VERY LIKELY AFFECTED even if nobody sends through Gmail any more.
- **DKIM selectors cannot be listed.** The actor probes ~25 common selectors with wildcard detection; "not found" means none of the common ones exist, not that the domain has no DKIM.
- **Only public DNS is read** through public DNS-over-HTTPS resolvers. No mailbox, login, SMTP connection or email content is touched.
- **Transient DNS failures** can produce CANNOT TELL; re-run those domains.
- **Not affiliated with Google.** The background on the January 2027 change comes from Google's public help article; check it for the latest wording.

## Pricing

**Pay per event: $0.002 per domain checked** — that is **$2 per 1,000 domains**.

| Apify plan | Price per domain | Per 1,000 domains |
|---|---|---|
| Free / Bronze | $0.002 | $2.00 |
| Silver | $0.0018 | $1.80 |
| Gold and higher | $0.0015 | $1.50 |

Invalid entries (`invalid_input`) are **not billed**. The `onlyAffected` option hides rows from the output but does not change the price — every checked domain counts.

**Worked examples (Free/Bronze price):**

| Job | Domains | Cost |
|---|---|---|
| Free-plan run | 25 | 25 × $0.002 = **$0.05** |
| Small MSP portfolio | 200 | 200 × $0.002 = **$0.40** |
| Agency client list | 1,000 | 1,000 × $0.002 = **$2.00** |
| Registrar customer segment | 5,000 (one full run) | 5,000 × $0.002 = **$10.00** |
| Monthly re-check of 300 domains, December + January | 600 | 600 × $0.002 = **$1.20** |

On Silver, 1,000 domains cost $1.80; on Gold and higher, $1.50. You can set a maximum cost per run in Apify; the actor stops cleanly when it is reached.

## Tips

- **Schedule monthly re-checks until January 2027.** Use an Apify schedule with the same domain list to catch clients who moved, added a forwarder or fixed their setup.
- **Combine `onlyAffected` with export to build an outreach list.** You get only the domains that need action, with the provider, reasons and recommended option already filled in.
- **Use `checkerUrl` to send each client their personal plan.** It opens the free web tool pre-filled for their domain, with step-by-step migration guidance.
- **Sort by `receivingProvider`** to batch clients by forwarder: one set of instructions for Cloudflare Email Routing, another for ImprovMX, and so on.
- **Check `spfLookups` and `spfIssues`** before adding a relay. If SPF is already near 10 lookups, use `suggestedSpfRecord` as a starting point and trim unused includes.
- **Feed email addresses, not just domains,** when you have them: the row keeps the address in `email`, which makes mail-merge outreach easy.
- **Watch DMARC.** A domain with `p=reject` and a new relay that is not in SPF or DKIM-aligned will lose mail; fix SPF/DKIM first.

## Want other website/email data?

More actors from the same developer at **[apify.com/myagizm](https://apify.com/myagizm)**:

| Actor | What it does |
|---|---|
| [Email Verifier](https://apify.com/myagizm/email-verifier) | Verify email addresses in bulk before outreach. |
| [Domain RDAP Lookup](https://apify.com/myagizm/domain-rdap-lookup) | Registrar, registration dates and status for domains. |
| [Website Tech Stack Detector](https://apify.com/myagizm/website-tech-stack-detector) | Detect the technologies a website runs. |
| [Website Contact Finder](https://apify.com/myagizm/website-contact-finder) | Find contact details for a list of websites. |
| [Website Contact Extractor](https://apify.com/myagizm/website-contact-extractor) | Extract emails, phones and social links from website pages. |
| [Website SEO Audit](https://apify.com/myagizm/website-seo-audit) | Technical SEO audit for websites. |
| [Cookie Consent & Pixel Leak Scanner](https://apify.com/myagizm/consent-mode-pixel-leak-scanner) | GDPR cookie banner and Consent Mode v2 audit from an EU IP. |
| [Google Maps Scraper](https://apify.com/myagizm/google-maps-scraper) | Business listings from Google Maps for lead lists. |

Checking a single domain? Use the free web tool: **[gmail-sendas-2027.pages.dev](https://gmail-sendas-2027.pages.dev/)**.

## Use it from AI agents (MCP)

The actor works with any **MCP-compatible AI assistant, agent framework or IDE** through the Apify MCP server:

```
https://mcp.apify.com?actors=myagizm/gmail-send-as-2027-checker
```

Example client configuration:

```json
{
  "mcpServers": {
    "gmail-send-as-2027": {
      "url": "https://mcp.apify.com?actors=myagizm/gmail-send-as-2027-checker",
      "headers": { "Authorization": "Bearer <APIFY_TOKEN>" }
    }
  }
}
```

Example prompts for your agent:

- "Check these 40 client domains for the Gmail January 2027 Send-As change and list the ones that are very likely affected, with their forwarder."
- "Which of our customers' domains use Cloudflare Email Routing and would need an SMTP relay?"
- "Draft a short email for each affected domain using its recommended option and checker link."

## Integrations and API

Run the actor from your own code, schedules, webhooks, Make, Zapier, n8n, Google Sheets or Slack through standard Apify integrations. Three `curl` examples:

**1. Run and get results in one call (synchronous, best for up to a few hundred domains):**

```bash
curl -X POST "https://api.apify.com/v2/acts/myagizm~gmail-send-as-2027-checker/run-sync-get-dataset-items?token=$APIFY_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"domains":["sindresorhus.com","jvns.ca","you@example.com"],"onlyAffected":false}'
```

**2. Start an asynchronous run (best for large lists):**

```bash
curl -X POST "https://api.apify.com/v2/acts/myagizm~gmail-send-as-2027-checker/runs?token=$APIFY_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"domains":["example.com","example.org","you@example.net"],"onlyAffected":true}'
```

The response contains the run `id`, `defaultDatasetId` and `defaultKeyValueStoreId`.

**3. Download the dataset items (CSV, JSON, XLSX…):**

```bash
curl "https://api.apify.com/v2/datasets/<DATASET_ID>/items?format=csv&fields=domain,verdict,receivingProvider,recommendedOption,checkerUrl&token=$APIFY_TOKEN"
```

The run summary is at `https://api.apify.com/v2/key-value-stores/<STORE_ID>/records/SUMMARY`.

## Support

Found a domain that was classified wrong, a provider that is not recognised, or need a new field? Open a ticket in the **Issues** tab of this actor. Include the domain and what you expected — DNS-only checks are easy to reproduce.

## FAQ

**1. What exactly ends in January 2027?**
Gmail on the web ends "Send mail as" for third-party addresses, Gmailify, and POP fetching ("Check mail from other accounts"). See [Google's help article](https://support.google.com/mail/answer/17101213).

**2. Will forwarded mail stop arriving in Gmail?**
No. Auto-forwarding from a third-party provider into Gmail keeps working. Replying *as* the custom address from Gmail through "Send mail as" is what ends.

**3. Is Google Workspace affected?**
No. Workspace aliases and Workspace "Send as" are not affected, and the actor marks Workspace domains NOT AFFECTED.

**4. What about sending as another Gmail address?**
Not affected. A `@gmail.com` input is marked NOT AFFECTED.

**5. Which setup is hit hardest?**
A custom domain that receives through a forwarder (Cloudflare Email Routing, ImprovMX, Forward Email, Namecheap/Porkbun forwarding, SimpleLogin) and replies from Gmail with "Send mail as". These get VERY LIKELY AFFECTED.

**6. Do existing setups stop working right now?**
Existing setups keep working during the transition, but new third-party "Send as" setups are already restricted.

**7. Does the actor log in to any mailbox or send email?**
No. It only reads public DNS records through public DNS-over-HTTPS resolvers.

**8. How accurate is the verdict?**
It is a strong signal, not proof. DNS shows where mail is received and who may send it, not how a person uses Gmail. Confirm with the domain owner.

**9. How many domains can I check per run?**
Up to 5,000 domains or email addresses per run. On the Apify free plan, 25 per run.

**10. How fast is it?**
About 8 domains in parallel, typically under a second per domain.

**11. How much does it cost?**
$0.002 per domain checked ($2 per 1,000) on Free/Bronze, $0.0018 on Silver, $0.0015 on Gold and higher. Invalid entries are free.

**12. Does `onlyAffected` reduce the cost?**
No. Every domain is still checked and billed; the option only hides rows that do not need action. The `SUMMARY` record still counts all of them.

**13. Can I mix email addresses and domains?**
Yes. Email addresses are reduced to their domain for the DNS checks, and the address is kept in the `email` field.

**14. What does `invalid_input` mean?**
The entry is not a valid domain or email address. You get a row with `status: "invalid_input"` and an `errorMessage`, and it is not billed.

**15. Why is a domain CANNOT TELL?**
The domain does not exist, has no usable MX record, or the DNS lookups failed. Check the spelling and re-run.

**16. Why does "no DKIM selectors found" not mean no DKIM?**
DKIM selectors cannot be listed from DNS. The actor tests ~25 common ones; a custom selector will not show up.

**17. A client left Google Workspace last month — why VERY LIKELY AFFECTED?**
Their SPF probably still includes Google, which on a non-Workspace domain looks like Gmail "Send mail as". Remove the stale include and re-check.

**18. What should affected users do?**
The ranked plan offers: keep the forwarder and send through an SMTP relay from a mail client; move to a full mailbox provider; move to Google Workspace; or use the Gmail mobile app with the account added via IMAP/SMTP.

**19. Will adding an SMTP relay break my SPF?**
It can if SPF is already near 10 lookups. Check `spfLookups` and use `suggestedSpfRecord` as a merged starting point.

**20. Is there a free way to check one domain?**
Yes: the free web tool [gmail-sendas-2027.pages.dev](https://gmail-sendas-2027.pages.dev/) runs in your browser, one domain at a time, and is open source.

**21. Can I use it from an AI agent?**
Yes, through the Apify MCP server at `https://mcp.apify.com?actors=myagizm/gmail-send-as-2027-checker`.

**22. Is this an official Google tool?**
No. It is an independent tool and is not affiliated with Google.

## Related searches

gmail send as 2027 · gmail send mail as ending · gmail send as third party address shutdown · gmail gmailify ending 2027 · gmail pop fetching ending · gmail check mail from other accounts removed · cloudflare email routing gmail reply · cloudflare email routing send as gmail alternative · improvmx gmail send as · forward email gmail send as · namecheap email forwarding gmail reply · porkbun email forwarding gmail · simplelogin gmail send as · custom domain email gmail 2027 · bulk mx lookup · bulk spf checker · spf 10 lookup limit checker · bulk dmarc checker · dkim selector checker · email provider detection from mx · find domains using email forwarding · msp email migration audit · gmail smtp relay for custom domain · send as custom domain without gmail · gmail 2027 migration plan · domain email audit tool

## Disclaimer

This actor is an independent tool and is **not affiliated with, endorsed by or sponsored by Google**. Gmail, Google Workspace and other names are trademarks of their respective owners. Results are based on public DNS records only and are a strong signal, not a guarantee of how a domain or person uses Gmail. Always confirm with the domain owner before making changes. Information about the January 2027 change is taken from Google's public help article; Google may update it.

## Resources

- Google help article on the change: [support.google.com/mail/answer/17101213](https://support.google.com/mail/answer/17101213)
- Free web tool (one domain, in your browser): [gmail-sendas-2027.pages.dev](https://gmail-sendas-2027.pages.dev/)
- Open-source code of the web tool: [github.com/myagizmaktav/gmail-sendas-2027-checker](https://github.com/myagizmaktav/gmail-sendas-2027-checker)
- This actor: [apify.com/myagizm/gmail-send-as-2027-checker](https://apify.com/myagizm/gmail-send-as-2027-checker)
- Developer profile: [apify.com/myagizm](https://apify.com/myagizm)
- Apify MCP server: [mcp.apify.com](https://mcp.apify.com?actors=myagizm/gmail-send-as-2027-checker)

---

## 中文说明

# Gmail Send-As 2027 检测器 —— 批量检测域名是否受 Gmail 2027 年 1 月停用"以其他地址发送"、Gmailify 和 POP 收信影响（MX、SPF、DKIM、DMARC）

**一次性找出所有会在 Gmail 2027 年 1 月停用第三方地址"以其他地址发送"（Send mail as）后出问题的域名。** Gmail Send-As 2027 检测器是一款**批量域名审计工具**，只读取**公开 DNS** —— **MX、SPF（递归解析 include 并统计 10 次查询上限）、DMARC、约 25 个常见 DKIM 选择器以及 NS** —— 每次运行最多检测 **5,000 个域名或邮箱地址**。它会识别每个域名的**收信服务商**（近 40 家：**Cloudflare Email Routing、ImprovMX、Forward Email、Namecheap 与 Porkbun 转发、SimpleLogin、Google Workspace、Microsoft 365、Fastmail、Proton、Zoho、iCloud** 等），列出 **SPF 中的发信服务**，给出明确的**结论（不受影响 / 很可能受影响 / 可能受影响 / 无法判断）**、**按优先级排序的迁移方案**、**推荐的 SMTP 中继及合并后的 SPF 记录**，并为每个域名生成**完整的 Markdown 报告**。适合 **MSP、IT 管理员、建站与主机代理商、域名注册商、邮件转发与 SMTP 中继服务商、邮件送达顾问以及 SaaS 团队**，帮助他们在用户发现问题之前，弄清楚**哪些域名和客户**会受到 **Gmail Send-As 停用、Gmailify 终止和 POP 收信终止**的影响。

> **一分钟内完成首批域名检测。** 粘贴域名或邮箱地址列表，点击 Start，然后按结论筛选结果。

本 Actor 是免费开源网页工具 **[gmail-sendas-2027.pages.dev](https://gmail-sendas-2027.pages.dev/)** 的批量版本（网页版一次检测一个域名，在浏览器中运行，源码见 [GitHub](https://github.com/myagizmaktav/gmail-sendas-2027-checker)）。检测逻辑和结论规则完全相同，但可以一次处理成百上千个域名，并输出结构化数据，可导出为 CSV、Excel、JSON 或导入 CRM。

---

## 目录

- [它能做什么？](#它能做什么)
- [谁在使用？](#谁在使用)
- [2027 年 1 月会发生什么变化](#2027-年-1-月会发生什么变化)
- [输出哪些数据？](#输出哪些数据)
- [结论等级](#结论等级)
- [使用方法](#使用方法)
- [输入示例](#输入示例)
- [输出示例](#输出示例)
- [准确性与局限](#准确性与局限)
- [价格](#价格)
- [使用技巧](#使用技巧)
- [需要其他网站/邮件数据？](#需要其他网站邮件数据)
- [在 AI 智能体中使用（MCP）](#在-ai-智能体中使用mcp)
- [集成与 API](#集成与-api)
- [技术支持](#技术支持)
- [常见问题](#常见问题)
- [相关搜索](#相关搜索)
- [免责声明](#免责声明)
- [参考资源](#参考资源)

---

## 它能做什么？

- ✅ **每次运行批量检测最多 5,000 个域名或邮箱地址**（Apify 免费套餐：每次 25 个）。`example.com` 与 `you@example.com` 可以混合输入，重复项会自动去除。
- ✅ **针对 Gmail 2027 年 1 月的变化，为每个域名给出结论**：不受影响、很可能受影响、可能受影响或无法判断，并附通俗易懂的原因说明。
- ✅ **通过 MX 识别收信服务商**，覆盖 近 40 家已知服务商，并归类为 `forwarder`（转发）、`workspace`、`mailbox`（邮箱）或 `unknown`（未知）。
- ✅ **识别受影响最严重的邮件转发服务**：Cloudflare Email Routing、ImprovMX、Forward Email、注册商转发（Namecheap、Porkbun）、SimpleLogin 等。
- ✅ **完整解析 SPF**：递归跟踪 `include:` 记录，按 **10 次 DNS 查询上限**计数，列出识别到的发信服务并报告问题。
- ✅ **读取 DMARC**：策略（`none` / `quarantine` / `reject`）、完整记录及问题。
- ✅ **探测约 25 个常见 DKIM 选择器**，带通配符检测，避免泛解析 DNS 区域造成误报。
- ✅ **读取 NS 记录**，并标记域名是否托管在 Cloudflare DNS 上。
- ✅ **为受影响域名生成排序后的迁移方案**：保留转发服务，通过 SMTP 中继从邮件客户端发信；迁移到完整的邮箱服务商；迁移到 Google Workspace；或在 Gmail 手机应用中通过 IMAP/SMTP 添加账号。
- ✅ **在适用时推荐 SMTP 中继并给出合并后的 SPF 记录**，修复时不会破坏现有发信服务。
- ✅ **为每个域名生成完整 Markdown 报告**（`reportMarkdown`），可直接粘贴到工单、邮件或知识库。
- ✅ **为每个域名生成免费网页工具的预填链接**（`checkerUrl`），客户点一下就能看到自己的专属方案。
- ✅ **`onlyAffected` 过滤选项**：只输出受影响的行，方便整理通知或整改名单；所有域名仍会计入本次运行的 `SUMMARY` 记录。
- ✅ **快速轻量**：只查 DNS，约 8 个域名并行，通常每个域名不到一秒。无需浏览器、无需登录、不访问任何邮箱。
- ✅ **计费公平**：无效条目会生成一行 `invalid_input` 状态的记录，**不收费**。

## 谁在使用？

| 用户 | 用途 |
|---|---|
| **MSP 与 IT 管理员** | 一次审计所有客户域名，找出通过转发服务收信、再用 Gmail 回信的域名，在 2027 年 1 月之前安排迁移。 |
| **建站与主机代理商** | 检查所有用免费转发（Cloudflare Email Routing、注册商转发）上线的小企业域名，并提供修复服务。 |
| **域名注册商与邮件转发服务商** | 找出哪些客户把邮件转发到 Gmail 并用"以其他地址发送"回信，主动通知他们。 |
| **SMTP 中继服务商** | 找出邮件客户端需要外发中继的域名 —— 这正是中继能解决的场景。 |
| **邮件送达顾问** | 在一张表里获得整个域名组合的 MX、SPF 查询次数、DMARC 策略、DKIM 选择器以及 Gmail 2027 结论。 |
| **SaaS 团队** | 审计客户的发信域名，预判支持工单并更新入门文档。 |
| **邮箱服务商的销售团队** | 建立受影响域名（转发 + Gmail 回信）的潜在客户名单，这些域名需要一个真正的邮箱。 |

## 2027 年 1 月会发生什么变化

Google 在官方帮助文章 **[support.google.com/mail/answer/17101213](https://support.google.com/mail/answer/17101213)** 中宣布，从 **2027 年 1 月**起，网页版 Gmail 将停止三项功能：

1. **第三方地址的"以其他地址发送"（Send mail as）** —— 即在 Gmail 中通过外部 SMTP 服务器以 `you@yourdomain.com` 身份回信。
2. **Gmailify** —— 为非 Gmail 账号提供 Gmail 功能的关联服务。
3. **网页版 Gmail 中的 POP 收信（"查看其他账号中的邮件"）。**

相关公告从 2026 年第三季度开始发布。**过渡期内现有设置仍可使用，但新的第三方"以其他地址发送"设置已经受到限制。**

**不受影响：** 用"以其他地址发送"添加的其他 Gmail 地址，以及 Google Workspace 别名 / Workspace 的"以其他地址发送"。**从第三方服务商自动转发到 Gmail 仍然有效**，**其他应用通过 IMAP/SMTP 访问 Gmail 也继续保留。**

**受影响最严重的配置**是：自定义域名通过转发服务收信 —— Cloudflare Email Routing、ImprovMX、Forward Email、Namecheap 或 Porkbun 等注册商转发、SimpleLogin —— 再在 Gmail 中用"以其他地址发送"回信。来信仍会正常到达，停止的是在网页版 Gmail 中*以*自定义地址回信。本 Actor 在 DNS 中查找的正是这种模式。

## 输出哪些数据？

每个输入对应一行数据。**所有行**都包含的字段：

| 字段 | 类型 | 说明 |
|---|---|---|
| `input` | string | 你输入的原始内容（域名或邮箱地址）。 |
| `status` | string | `ok` 表示检测完成；`invalid_input` 表示该条目不是域名或邮箱地址（不收费）；`error` 表示检测未能完成。 |

**检测完成时**（`status: "ok"`）包含的字段：

| 字段 | 类型 | 说明 |
|---|---|---|
| `domain` | string | 被检测的域名（如果输入的是邮箱地址，则取其域名部分）。 |
| `email` | string \| null | 如果输入的是邮箱地址，则为该地址。 |
| `verdict` | string | 可读的结论，例如 `VERY LIKELY AFFECTED` 或 `NOT AFFECTED (Google Workspace)`。 |
| `verdictLevel` | string | 用于筛选的稳定键值：`not-affected`、`very-likely`、`possibly`、`cannot-tell`。 |
| `reasons` | string[] | 结论背后的原因说明（英文）。 |
| `receivingProvider` | string \| null | 根据 MX 识别出的收信服务商（如 `Cloudflare Email Routing`、`Microsoft 365`）。 |
| `receivingType` | string \| null | `forwarder`、`workspace`、`mailbox`、`unknown` 或 `none`（无可用 MX）。 |
| `mxHosts` | string[] | MX 主机名。 |
| `onCloudflareDns` | boolean | 域名的 NS 是否为 Cloudflare。 |
| `nameservers` | string[] | NS 记录。 |
| `spfRecord` | string \| null | 域名的 SPF 记录。 |
| `spfSenders` | string[] | SPF 中识别出的发信服务（包含嵌套 include）。 |
| `spfLookups` | number \| null | SPF 所需的 DNS 查询次数（上限为 10）。 |
| `spfIssues` | string[] | SPF 错误和警告（如查询次数过多、存在多条记录）。 |
| `dmarcPolicy` | string \| null | `none`、`quarantine` 或 `reject`。 |
| `dmarcRecord` | string \| null | 完整的 DMARC 记录。 |
| `dmarcIssues` | string[] | DMARC 错误和警告。 |
| `dkimSelectorsFound` | string[] | 在约 25 个常见选择器中找到的 DKIM 选择器，已知时附带服务商名称。 |
| `recommendedOption` | string \| null | 排名第一的迁移方案。 |
| `migrationOptions` | string[] | 全部迁移方案，按优先级排序。 |
| `suggestedRelay` | string \| null | 推荐用于邮件客户端发信的 SMTP 中继。 |
| `suggestedSpfRecord` | string \| null | 需要修改时，包含推荐中继的合并 SPF 记录。 |
| `checkerUrl` | string | 预填该域名的免费网页工具链接。 |
| `reportMarkdown` | string | 该域名的完整 Markdown 报告（英文）。 |
| `checkedAt` | string | 检测时间（ISO 8601）。 |

**出现问题时**（`status: "invalid_input"` 或 `"error"`）包含的字段：

| 字段 | 类型 | 说明 |
|---|---|---|
| `errorMessage` | string | 该条目无法检测的原因。 |

**运行汇总。** 本次运行的 key-value store 中还会写入一条 `SUMMARY` 记录：`{ "checked": <数量>, "failed": <数量>, "verdicts": { "<结论>": <数量>, ... } }`。它统计所有已检测的域名，包括被 `onlyAffected` 隐藏的域名。

## 结论等级

| 结论 | `verdictLevel` | 含义 | 典型 DNS 特征 |
|---|---|---|---|
| **NOT AFFECTED（不受影响）** | `not-affected` | 此次变化不适用：Google Workspace 域名或 Gmail 地址。 | MX 指向 Google；或输入为 `@gmail.com`。 |
| **VERY LIKELY AFFECTED（很可能受影响）** | `very-likely` | 域名通过没有自有邮箱的转发服务收信，因此在 Gmail 中以该地址回信依赖"以其他地址发送"—— 而该功能将停止。非 Workspace 域名在 SPF 中授权 Google（典型的通过 Gmail SMTP 发信迹象）时，也会给出此结论。 | MX 位于 Cloudflare Email Routing、ImprovMX、Forward Email、注册商转发、SimpleLogin 等；或非 Google 的 MX 加上 `include:_spf.google.com`。 |
| **POSSIBLY AFFECTED（可能受影响）** | `possibly` | 域名在别处有真实邮箱（主机邮箱、Microsoft 365、Fastmail、Zoho 等），或是个人消费级邮箱（Outlook.com、Yahoo 等）。只有当该邮箱同时在 Gmail 中通过"以其他地址发送"、POP 收信或 Gmailify 使用时才受影响。 | MX 位于邮箱服务商、邮件过滤网关或未知主机，且 SPF 中没有 Google。 |
| **CANNOT TELL（无法判断）** | `cannot-tell` | DNS 无法回答这个问题：域名不存在、没有 MX 或为 null MX，或查询失败。 | NXDOMAIN、null MX、无 MX、解析器错误。 |

## 使用方法

1. 在 Apify 上打开本 Actor，进入 **Input** 页签。
2. 在"Domains or email addresses"中粘贴**域名或邮箱地址**，每行一个（`example.com` 或 `you@example.com`）。
3. 可选：如果只想看需要处理的行，开启 **"Only output affected domains"**（`onlyAffected`）。
4. 点击 **Start**。几百个域名的检测通常几分钟内完成。
5. 打开 **Output** 页签，按 `verdictLevel`、`receivingType` 或 `receivingProvider` 筛选或排序。
6. 导出为 **CSV、Excel、JSON 或 XML**，或通过 API 获取结果。
7. 把 `checkerUrl` 发给每个受影响的客户，或把 `reportMarkdown` 粘贴到你的工单系统。

## 输入示例

```json
{"domains":["sindresorhus.com","jvns.ca","you@example.com"],"onlyAffected":false}
```

| 字段 | 类型 | 必填 | 说明 |
|---|---|---|---|
| `domains` | 字符串数组 | 是 | 域名或邮箱地址，每项一个。每次最多 5,000 个（Apify 免费套餐为 25 个）。 |
| `onlyAffected` | 布尔值 | 否（默认 `false`） | 只把"很可能受影响"和"可能受影响"的行写入数据集。所有域名仍会被检测、计费并计入 `SUMMARY`。 |

## 输出示例

`sindresorhus.com` 的一行真实结果（`reportMarkdown` 已截短）：

```json
{
  "input": "sindresorhus.com",
  "domain": "sindresorhus.com",
  "email": null,
  "verdict": "VERY LIKELY AFFECTED",
  "verdictLevel": "very-likely",
  "reasons": [
    "Incoming mail is handled by Cloudflare Email Routing, a forwarding service with no mailbox of its own.",
    "Forwarding into Gmail keeps working. But replying as this address from Gmail needs Gmail's \"Send mail as\" with an external SMTP server, and that is what ends in January 2027."
  ],
  "receivingProvider": "Cloudflare Email Routing",
  "receivingType": "forwarder",
  "mxHosts": [
    "route3.mx.cloudflare.net",
    "route1.mx.cloudflare.net",
    "route2.mx.cloudflare.net"
  ],
  "onCloudflareDns": true,
  "nameservers": [
    "charles.ns.cloudflare.com",
    "rachel.ns.cloudflare.com"
  ],
  "spfRecord": "v=spf1 include:_spf.mx.cloudflare.net ~all",
  "spfSenders": [
    "Cloudflare Email Routing / Email Service"
  ],
  "spfLookups": 1,
  "spfIssues": [],
  "dmarcPolicy": "reject",
  "dmarcRecord": "v=DMARC1; p=reject; sp=reject; adkim=s; aspf=s; rua=mailto:6b780e7448654f8d9d751511fad9d398@dmarc-reports.cloudflare.net;",
  "dmarcIssues": [],
  "dkimSelectorsFound": [
    "cf2024-1 (Cloudflare Email Routing)"
  ],
  "recommendedOption": "Keep receiving with Cloudflare Email Routing; send from a mail client through an SMTP relay",
  "migrationOptions": [
    "Keep receiving with Cloudflare Email Routing; send from a mail client through an SMTP relay",
    "Move the address to a full mailbox provider",
    "Move the domain to Google Workspace",
    "Use the Gmail mobile app with the account added via IMAP/SMTP"
  ],
  "suggestedRelay": "Cloudflare Email Service (Email Sending)",
  "suggestedSpfRecord": null,
  "checkerUrl": "https://gmail-sendas-2027.pages.dev/?d=sindresorhus.com",
  "reportMarkdown": "# Gmail Send-As 2027 check: sindresorhus.com\n\nChecked: 2026-12-08T16:06:59.386Z  \nVerdict: **VERY LIKELY AFFECTED**\n\n- Incoming mail is handled by Cloudflare Email Routing, a forwarding service with no mailbox of its own.\n- Forwarding into Gmail keeps working. But replying as this address from Gmail needs Gmail's \"Send mail as\" with an external SMTP server, and that is what ends in January 2027.\n\n## Receiving (MX)\nProvider: **Cloudflare Email Routing** (forwarder)\n\n| Priority | Host | Detected |\n|---|---|---|\n| 8 | route3.mx.cloudflare.net | Cloudflare Email Routing |\n| 69 | route1.mx.cloudfla\u2026",
  "checkedAt": "2026-12-08T16:06:59.386Z",
  "status": "ok"
}
```

## 准确性与局限

- **DNS 无法看到一个人实际如何使用 Gmail。** 转发型 MX 且没有邮箱，强烈表明域名所有者在 Gmail 中收信并回信，但这不是证据。请把结论视为强信号而非定论，采取行动前与域名所有者确认。
- **最近离开 Google Workspace 的域名**可能仍在 SPF 中保留 Google 的 `include:`，即使已经没人通过 Gmail 发信，结论也可能是"很可能受影响"。
- **DKIM 选择器无法被列举。** 本 Actor 带通配符检测地探测约 25 个常见选择器；"未找到"只表示常见选择器都不存在，不代表该域名没有 DKIM。
- **只读取公开 DNS**，通过公共 DNS-over-HTTPS 解析器查询。不接触任何邮箱、登录、SMTP 连接或邮件内容。
- **临时 DNS 故障**可能导致"无法判断"，重新检测这些域名即可。
- **与 Google 无关联。** 关于 2027 年 1 月变化的背景信息来自 Google 公开的帮助文章，请以其最新内容为准。

## 价格

**按事件计费：每检测一个域名 $0.002** —— 即**每 1,000 个域名 $2**。

| Apify 套餐 | 每个域名 | 每 1,000 个域名 |
|---|---|---|
| Free / Bronze | $0.002 | $2.00 |
| Silver | $0.0018 | $1.80 |
| Gold 及以上 | $0.0015 | $1.50 |

无效条目（`invalid_input`）**不收费**。`onlyAffected` 只是在输出中隐藏行，不会改变价格 —— 每个被检测的域名都计费。

**计算示例（Free/Bronze 价格）：**

| 场景 | 域名数 | 费用 |
|---|---|---|
| 免费套餐单次运行 | 25 | 25 × $0.002 = **$0.05** |
| 小型 MSP 域名组合 | 200 | 200 × $0.002 = **$0.40** |
| 代理商客户名单 | 1,000 | 1,000 × $0.002 = **$2.00** |
| 注册商客户分组 | 5,000（一次满额运行） | 5,000 × $0.002 = **$10.00** |
| 300 个域名在 12 月和 1 月各复查一次 | 600 | 600 × $0.002 = **$1.20** |

Silver 套餐下 1,000 个域名为 $1.80；Gold 及以上为 $1.50。你可以在 Apify 中设置单次运行的最高费用，达到上限时 Actor 会正常停止。

## 使用技巧

- **在 2027 年 1 月之前每月定期复查。** 用同一份域名列表设置 Apify 定时任务，及时发现客户迁移、新增转发或已修复的情况。
- **将 `onlyAffected` 与导出结合，生成通知名单。** 只保留需要处理的域名，服务商、原因和推荐方案都已填好。
- **用 `checkerUrl` 给每位客户发送专属方案。** 链接会打开预填该域名的免费网页工具，提供分步迁移指导。
- **按 `receivingProvider` 排序**，按转发服务分批处理客户：Cloudflare Email Routing 一套说明，ImprovMX 一套说明，以此类推。
- **添加中继前先看 `spfLookups` 和 `spfIssues`。** 如果 SPF 已接近 10 次查询，以 `suggestedSpfRecord` 为起点，并删除不再使用的 include。
- **有邮箱地址时直接输入邮箱地址**，而不只是域名：地址会保留在 `email` 字段中，方便邮件合并批量通知。
- **注意 DMARC。** 如果域名是 `p=reject`，而新中继既不在 SPF 中也没有 DKIM 对齐，邮件会被拒收；请先修好 SPF/DKIM。

## 需要其他网站/邮件数据？

同一开发者的更多 Actor，见 **[apify.com/myagizm](https://apify.com/myagizm)**：

| Actor | 功能 |
|---|---|
| [Email Verifier](https://apify.com/myagizm/email-verifier) | 在外联前批量验证邮箱地址。 |
| [Domain RDAP Lookup](https://apify.com/myagizm/domain-rdap-lookup) | 查询域名的注册商、注册日期和状态。 |
| [Website Tech Stack Detector](https://apify.com/myagizm/website-tech-stack-detector) | 检测网站使用的技术栈。 |
| [Website Contact Finder](https://apify.com/myagizm/website-contact-finder) | 为一批网站查找联系方式。 |
| [Website Contact Extractor](https://apify.com/myagizm/website-contact-extractor) | 从网页中提取邮箱、电话和社交链接。 |
| [Website SEO Audit](https://apify.com/myagizm/website-seo-audit) | 网站技术 SEO 审计。 |
| [Cookie Consent & Pixel Leak Scanner](https://apify.com/myagizm/consent-mode-pixel-leak-scanner) | 从欧盟 IP 审计 GDPR Cookie 横幅和 Consent Mode v2。 |
| [Google Maps Scraper](https://apify.com/myagizm/google-maps-scraper) | 抓取 Google 地图商家信息，用于潜在客户名单。 |

只想检测一个域名？请使用免费网页工具：**[gmail-sendas-2027.pages.dev](https://gmail-sendas-2027.pages.dev/)**。

## 在 AI 智能体中使用（MCP）

通过 Apify MCP 服务器，本 Actor 可在任何**支持 MCP 的 AI 助手、智能体框架或 IDE** 中使用：

```
https://mcp.apify.com?actors=myagizm/gmail-send-as-2027-checker
```

客户端配置示例：

```json
{
  "mcpServers": {
    "gmail-send-as-2027": {
      "url": "https://mcp.apify.com?actors=myagizm/gmail-send-as-2027-checker",
      "headers": { "Authorization": "Bearer <APIFY_TOKEN>" }
    }
  }
}
```

可以对智能体这样说：

- "检查这 40 个客户域名是否受 Gmail 2027 年 1 月 Send-As 变化影响，列出很可能受影响的域名及其转发服务。"
- "我们客户的哪些域名在用 Cloudflare Email Routing，需要 SMTP 中继？"
- "根据推荐方案和检测链接，为每个受影响的域名起草一封简短的通知邮件。"

## 集成与 API

可以通过你自己的代码、定时任务、Webhook、Make、Zapier、n8n、Google Sheets 或 Slack 等标准 Apify 集成运行本 Actor。三个 `curl` 示例：

**1. 一次调用完成运行并返回结果（同步，适合几百个以内的域名）：**

```bash
curl -X POST "https://api.apify.com/v2/acts/myagizm~gmail-send-as-2027-checker/run-sync-get-dataset-items?token=$APIFY_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"domains":["sindresorhus.com","jvns.ca","you@example.com"],"onlyAffected":false}'
```

**2. 启动异步运行（适合大批量列表）：**

```bash
curl -X POST "https://api.apify.com/v2/acts/myagizm~gmail-send-as-2027-checker/runs?token=$APIFY_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"domains":["example.com","example.org","you@example.net"],"onlyAffected":true}'
```

响应中包含运行 `id`、`defaultDatasetId` 和 `defaultKeyValueStoreId`。

**3. 下载数据集结果（CSV、JSON、XLSX 等）：**

```bash
curl "https://api.apify.com/v2/datasets/<DATASET_ID>/items?format=csv&fields=domain,verdict,receivingProvider,recommendedOption,checkerUrl&token=$APIFY_TOKEN"
```

运行汇总位于 `https://api.apify.com/v2/key-value-stores/<STORE_ID>/records/SUMMARY`。

## 技术支持

发现域名分类错误、有服务商未被识别，或需要新增字段？请在本 Actor 的 **Issues** 页签提交问题，附上域名和你的预期结果 —— 纯 DNS 检测很容易复现。

## 常见问题

**1. 2027 年 1 月到底停用什么？**
网页版 Gmail 停用第三方地址的"以其他地址发送"、Gmailify，以及 POP 收信（"查看其他账号中的邮件"）。详见 [Google 帮助文章](https://support.google.com/mail/answer/17101213)。

**2. 转发到 Gmail 的邮件会收不到吗？**
不会。从第三方服务商自动转发到 Gmail 仍然有效。停止的是通过"以其他地址发送"在 Gmail 中*以*自定义地址回信。

**3. Google Workspace 受影响吗？**
不受影响。Workspace 别名和 Workspace 的"以其他地址发送"都不受影响，本 Actor 会把 Workspace 域名标为"不受影响"。

**4. 以另一个 Gmail 地址发信呢？**
不受影响。`@gmail.com` 输入会被标为"不受影响"。

**5. 哪种配置受影响最大？**
自定义域名通过转发服务（Cloudflare Email Routing、ImprovMX、Forward Email、Namecheap/Porkbun 转发、SimpleLogin）收信，并在 Gmail 中用"以其他地址发送"回信。这类域名会被标为"很可能受影响"。

**6. 现有设置现在就会失效吗？**
过渡期内现有设置仍可使用，但新的第三方"以其他地址发送"设置已经受到限制。

**7. 本 Actor 会登录邮箱或发送邮件吗？**
不会。它只通过公共 DNS-over-HTTPS 解析器读取公开 DNS 记录。

**8. 结论有多准确？**
它是强信号，而不是证据。DNS 只能显示邮件在哪里接收、谁可能发信，无法显示一个人如何使用 Gmail。请与域名所有者确认。

**9. 每次运行可以检测多少个域名？**
最多 5,000 个域名或邮箱地址。Apify 免费套餐每次 25 个。

**10. 速度如何？**
约 8 个域名并行，通常每个域名不到一秒。

**11. 费用是多少？**
Free/Bronze 每个域名 $0.002（每 1,000 个 $2），Silver $0.0018，Gold 及以上 $0.0015。无效条目免费。

**12. `onlyAffected` 能降低费用吗？**
不能。所有域名仍会被检测和计费，该选项只隐藏无需处理的行。`SUMMARY` 记录仍会统计全部域名。

**13. 可以混合输入邮箱地址和域名吗？**
可以。邮箱地址会取其域名部分进行 DNS 检测，原地址保留在 `email` 字段中。

**14. `invalid_input` 是什么意思？**
该条目不是有效的域名或邮箱地址。你会得到一行 `status: "invalid_input"` 并附 `errorMessage`，且不收费。

**15. 为什么某个域名是"无法判断"？**
域名不存在、没有可用的 MX 记录，或 DNS 查询失败。请检查拼写后重新检测。

**16. 为什么"未找到 DKIM 选择器"不代表没有 DKIM？**
DKIM 选择器无法从 DNS 中列举。本 Actor 测试约 25 个常见选择器，自定义选择器不会被发现。

**17. 客户上个月刚离开 Google Workspace，为什么是"很可能受影响"？**
他们的 SPF 很可能仍包含 Google，在非 Workspace 域名上这看起来像是在用 Gmail "以其他地址发送"。删除过时的 include 后重新检测。

**18. 受影响的用户该怎么做？**
排序后的方案包括：保留转发服务，从邮件客户端通过 SMTP 中继发信；迁移到完整的邮箱服务商；迁移到 Google Workspace；或在 Gmail 手机应用中通过 IMAP/SMTP 添加账号。

**19. 添加 SMTP 中继会破坏我的 SPF 吗？**
如果 SPF 已接近 10 次查询，就有可能。请查看 `spfLookups`，并以 `suggestedSpfRecord` 作为合并后的起点。

**20. 有免费检测单个域名的方式吗？**
有：免费网页工具 [gmail-sendas-2027.pages.dev](https://gmail-sendas-2027.pages.dev/) 在浏览器中运行，一次检测一个域名，并且开源。

**21. 可以在 AI 智能体中使用吗？**
可以，通过 Apify MCP 服务器：`https://mcp.apify.com?actors=myagizm/gmail-send-as-2027-checker`。

**22. 这是 Google 官方工具吗？**
不是。这是独立工具，与 Google 无关联。

## 相关搜索

Gmail 以其他地址发送 2027 · Gmail Send mail as 停用 · Gmail 第三方地址发信停止 · Gmailify 停止服务 · Gmail POP 收信停用 · Gmail 查看其他账号中的邮件 取消 · Cloudflare Email Routing Gmail 回信 · Cloudflare 邮件转发 替代方案 · ImprovMX Gmail 发信 · Forward Email Gmail 发信 · Namecheap 邮件转发 Gmail · Porkbun 邮件转发 Gmail · SimpleLogin Gmail 发信 · 自定义域名邮箱 Gmail 2027 · 批量 MX 查询 · 批量 SPF 检测 · SPF 10 次查询上限 · 批量 DMARC 检测 · DKIM 选择器检测 · 通过 MX 识别邮件服务商 · 查找使用邮件转发的域名 · MSP 邮件迁移审计 · 自定义域名 SMTP 中继 · 不用 Gmail 以自定义域名发信 · Gmail 2027 迁移方案 · 域名邮件审计工具

## 免责声明

本 Actor 是独立工具，**与 Google 无关联，亦未获得 Google 的认可或赞助**。Gmail、Google Workspace 及其他名称均为其各自所有者的商标。结果仅基于公开 DNS 记录，是强信号，而不能保证反映某个域名或个人实际如何使用 Gmail。修改配置前请务必与域名所有者确认。关于 2027 年 1 月变化的信息来自 Google 公开的帮助文章，Google 可能会更新相关内容。

## 参考资源

- Google 关于此次变化的帮助文章：[support.google.com/mail/answer/17101213](https://support.google.com/mail/answer/17101213)
- 免费网页工具（单个域名，浏览器内运行）：[gmail-sendas-2027.pages.dev](https://gmail-sendas-2027.pages.dev/)
- 网页工具开源代码：[github.com/myagizmaktav/gmail-sendas-2027-checker](https://github.com/myagizmaktav/gmail-sendas-2027-checker)
- 本 Actor：[apify.com/myagizm/gmail-send-as-2027-checker](https://apify.com/myagizm/gmail-send-as-2027-checker)
- 开发者主页：[apify.com/myagizm](https://apify.com/myagizm)
- Apify MCP 服务器：[mcp.apify.com](https://mcp.apify.com?actors=myagizm/gmail-send-as-2027-checker)
