# Free limits and costs

**Short version: Unmask is free, and so is everything it uses by default.** The optional online checks use free accounts with daily limits. **A free key can never cost you money.** If you go over a limit, the service simply refuses the request until the quota resets, and Unmask tells you so.

_Prices and limits checked on 19 October 2026 against each provider's official page. Providers change them; follow the links for the current numbers._

| | Cost | Free limit | What happens if you go over |
|---|---|---|---|
| **Unmask itself** (all local checks) | Free, open source (MIT) | Unlimited | — |
| **Domain age** (rdap.org) | Free, no account | No published quota; 1 lookup per email you open | Rarely, a registry may refuse a lookup; Unmask shows "RDAP returned HTTP 429" and carries on |
| **Certificate history** (crt.sh) | Free, no account | No published quota; up to 4 lookups per email | crt.sh is often busy; Unmask shows that the lookup failed and carries on |
| **Mail records and signing keys** (dns.google) | Free, no account | No published quota for normal use | Unmask shows that the lookup failed and carries on |
| **VirusTotal** (files and links) | Free account | **4 lookups per minute, 500 per day** (about 15,500 per month) | "VirusTotal rate limit reached"; try again in a minute, or after 00:00 UTC for the daily limit. No charge. |
| **urlscan.io** (sandbox scans) | Free account | **50 private scans per day** (Unmask runs only private scans), 10,000 result lookups per day | "urlscan.io rate limit reached"; try again later. No charge. |
| **Redirect tracing** (built in) | Free | Unlimited (it runs in your browser) | — |
| **Your own trace server** (optional) | Free on your computer; free on Vercel Hobby | Vercel Hobby: 1M requests and 4 hours of active CPU per month | Hobby projects stop at the cap. They can't buy more, so there's no surprise bill. |

## How much will I actually use?

Domain age (rdap.org), certificate history (crt.sh) and mail records (dns.google) run by themselves when you open the panel on an email, and need no account. You can turn them off in Settings → Privacy; in Firefox they are off until you turn them on. Every other check runs **only when you click its button**.

| You check… | VirusTotal lookups | urlscan scans |
|---|---|---|
| One attachment | 1 | — |
| One link with **VirusTotal** | 1 | — |
| One link with **Sandbox scan** | — | 1 scan + a few result lookups |
| Saving a key with **Save & test** | 1 | 0 (uses the quota endpoint) |

Even checking 20 suspicious emails a day with every button stays far under the free limits. The one you might notice is VirusTotal's **4 per minute**: clicking five checks in a row will make the fifth wait a minute.

## VirusTotal

- **Free (Public API):** 4 requests/minute, 500/day; a VirusTotal staff member puts the monthly figure at about 15,500. Quotas reset daily at 00:00 UTC.
- **Rules for the free API:** it must not be used in commercial products or services, or in business workflows that don't contribute new files, and you may not register several accounts to get around the limits. Using **your own key, for yourself**, in a free open-source tool like Unmask is the intended personal use. **If you use Unmask at work** (for example, a security team checking reported emails), your organization needs a VirusTotal Premium licence.
- **Premium:** higher limits under a commercial licence. VirusTotal doesn't publish prices; you request a quote from their sales team.
- **Files are never uploaded.** Unmask only looks files up by their hash, so nobody else can ever see your documents.
- Official sources: [Public vs Premium API](https://docs.virustotal.com/reference/public-vs-premium-api), [API errors](https://docs.virustotal.com/reference/errors).

## urlscan.io

| Plan | Price | Private scans/day | Unlisted scans/day | Public scans/day | Result lookups/day |
|---|---|---|---|---|---|
| **Free** | $0 | 50 | 1,000 | 5,000 | 10,000 |
| Automate | $5,000/year (annual only) | 2,500 | 5,000 | 10,000 | 25,000 |
| Professional | $1,250/month or $12,500/year | 20,000 | 40,000 | 50,000 | 150,000 |
| Enterprise | $2,500/month or $25,000/year | 100,000 | 100,000 | 150,000 | 500,000 |
| Ultimate | $5,000/month or $50,000/year | 200,000 | 200,000 | 300,000 | 1,000,000 |

Prices exclude taxes. For personal use, **Free is all you need**.

**Visibility: always private.** Unmask submits every scan as *private*: only the API key that submitted it can see the result, the screenshot and the page contents. Private scans never appear in urlscan's public feed or search, nor in urlscan Pro for its security partners, and urlscan deletes them after your plan's retention period. Links in emails often carry your address or a personal token (password resets, invoices), so *public* and *unlisted* (which urlscan shares with its partners) are not offered. The free plan's 50 private scans a day are plenty for checking suspicious emails.

Official source: [urlscan.io pricing](https://urlscan.io/pricing/).

## Hybrid Analysis

A free community service run by CrowdStrike. A key needs a verified account and may need approval before API access works. Unmask only reads the existing report for a file's hash, so it never submits anything. Rate limits apply and are set by Hybrid Analysis.

## abuse.ch (MalwareBazaar and URLhaus)

Free with an abuse.ch account; one Auth-Key covers both. Unmask sends a file hash (MalwareBazaar) or a link (URLhaus), only when you click. Use is subject to abuse.ch's fair-use terms.

## PhishTank

No key is needed for anonymous link lookups, which are rate-limited by PhishTank. Unmask paces them and says so if the limit is reached. PhishTank is not issuing new API keys, so Unmask does not use one.

## Shared Google files

Unmask downloads the public Office-format copy of a Doc, Sheet, Slides or Drive file (up to 15 MB) from Google, anonymously. Private files cannot be read.

## Domain age (RDAP)

rdap.org is a free public service that forwards each lookup to the official registry for that domain ending (for example Verisign for `.com`). There is no account and no published quota. Unmask makes **one lookup per email**, only for the sender's domain, and you can turn it off in **Settings → Privacy**.

## Redirect tracing

Built into Unmask and free: it runs in your browser and costs nothing. The self-hosted server is only for people who'd rather the link's website saw a server's IP address instead of theirs ([BACKEND.md](BACKEND.md)).

- **On your own computer** (`pnpm backend`): free, no limits beyond your machine.
- **On Vercel Hobby:** free for personal, non-commercial use, including 1M function invocations, 4 hours of active CPU and 360 GB-hours of memory per month. Each trace is one invocation lasting a few seconds at most. Hobby accounts **can't buy extra usage**, so you're never billed; the project stops when it hits the cap.
- **On Vercel Pro:** $20/month including $20 of usage, then pay-as-you-go (for example $0.60 per extra million invocations, $0.128 per extra hour of active CPU). Only needed for a team or commercial deployment.
- The server has its own rate limit (30 traces per minute per IP by default, `UNMASK_RATE_LIMIT`).

Official source: [Vercel pricing](https://vercel.com/pricing).

## On-device AI (Chrome)

Free. Chrome's built-in model runs on your computer, with no account, key or limit. Chrome downloads the model once (several GB) after you click, and needs desktop Chrome with about 22 GB of free disk and 16 GB of memory, or a graphics card with more than 4 GB. Off by default. [Chrome's requirements](https://developer.chrome.com/docs/ai/prompt-api#review_the_hardware_requirements).

## What Unmask does when a limit is hit

- The button shows a plain message such as *"VirusTotal rate limit reached (free keys allow 4 lookups per minute). Try again shortly."*
- Nothing is retried in a loop, so a hit limit can't snowball.
- All local checks keep working: the risk score never depends on an online service.
