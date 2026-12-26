# Changelog

All notable changes to Unmask. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

## [0.8.0] - 2026-12-26

### Added
- **Scam radar:** when someone reports a scam, every other Unmask user is warned about emails that match it, and nobody's email is shared. **Report this scam** sends only one-way fingerprints (of the scam's website, sender domain, files, subject shape and layout) as a GitHub issue; once two people report the same one, it goes onto a public list that every copy of Unmask downloads and checks on the device. Scam watch cases are on it from the start.
- **Your year with Unmask:** a shareable picture of the year: emails checked, warnings, scams stopped, the brand faked most, the top trick, your riskiest week and longest streak. Made from the counts on your device.
- **Warnings where they were missing:** middle-clicks, picture maps, SVG links, phone and message links, forms and replies in other languages are now stopped before they open or send. Family mode has no way past them.
- **"Not checked" is said out loud**, everywhere, when Unmask could not read an email or part of it, instead of a clean result.
- **Forwarded emails are looked inside:** a scam a relative forwards to you is judged by its original sender and links.
- **More languages:** wording checks for 14 more languages, and about 70 more brands.
- **For schools and companies:** managed settings an administrator can lock, a shared protection list, switches for every outside service, ready-made policy files and a [data protection sheet](docs/TRUST.md).
- **Protection list:** paste suppliers from a spreadsheet, undo a removal, and import a file made for an administrator. The limits are now 500 companies and 500 people.
- **Practice:** 16 new emails, topics for home and work, class codes, sender and link evidence, the ones you missed at the end, and answers to download.
- **Family:** a recovery code for the PIN, a phone number for the helper, and a log of risky emails that were opened.
- **Bigger text**, better keyboard and screen reader use, and a panel with five tabs instead of eight.
- **Website:** one-click install in Edge, Brave and Opera, the message checker on phones, search engine basics and a check that fails the build on a broken link.

### Changed
- **The benchmark is honest about new scams.** It now has 400 phishing emails no check was written against: **82.5%** are caught. The 86.5% published before came from emails that had also been used to improve the checks.
- **Website access is asked for when a feature needs it**, not at install.
- API keys are stored apart, and the scripts inside Gmail and Outlook never load them.
- In a private window Unmask checks emails but remembers nothing. Settings → Privacy can delete what it remembers, or everything.
- A warning you hide stays hidden after a reload, with a button to show it again.

### Fixed
- Genuine Microsoft 365 (`onmicrosoft.com`) mail, `paypal.co.uk`, supplier invoices sent through accounting services, gift card adverts and everyday requests are no longer called scams.
- A stray `%` in an image address no longer removes the warning, and a very long or crafted email no longer freezes Gmail.
- The mark in the inbox can no longer land on a different email.
- **Protect** can no longer save a scammer's address as the real one.
- A link without `https://` is checked like any other.
- Text shared to the message checker on Android stays on the phone and never reaches the web server.
- The yearly recap counts the first and last days of the year in the right year.
- Reports claim only the evidence there is, keep file names in every language, and say when a PDF can't show a letter.
- An error page from PhishTank is no longer read as "no record of this link".
- Redirect tracing refuses private network addresses in every notation.
- **Patched dependencies:** `domutils`, `css-what`, `fast-xml-parser`, `hono`, `vite` and `ws`. Two of them, `domutils` and `css-what`, are part of the command-line tool and the Gmail add-on.

## [0.7.0] - 2026-11-25

### Added
- **A new icon:** the disguise peels back to reveal what an email is really hiding.
- **Command-line tool** (`unmask check`, `report`, `domain`), a **Gmail add-on** (preview) and Sigstore-signed release provenance.
- **Warn on fake sign-in pages on any website** (opt-in): a page with a password box that pretends to be PayPal, Microsoft or another brand it isn't gets a warning before you type. Checked on your device.
- **How this trick works:** every red flag links to a short lesson; 21 lessons on the new [How scams work](https://praneeth132006.github.io/Unmask/lessons.html) page.
- **Is your domain spoofable?** A free website tool that reads a domain's SPF, DMARC, DKIM, MX, MTA-STS and BIMI and gives the exact fix.
- **Check a message app:** an installable web page; on Android, share a text message to Unmask to check it.
- **Outlook add-in (preview):** *Check with Unmask* in Outlook on the web, desktop and mobile.
- **Community rules gallery** on the website, and a new rule for bank "update your KYC" lures.
- Weekly counts are kept for two years, not eight weeks.
- **Check a text message or link:** paste an SMS, a WhatsApp message, a bare link or a whole email and Unmask checks it on your device. Sender checks are skipped for messages, which have no real sender.
- **Why the score is N:** every check's points as a bar, adding up to the score, with good signs crossed out when something serious was found.
- **Warn someone:** copy or save a picture (or text) of the verdict for a family or team chat, with addresses defanged.
- **Preview the page safely:** with a urlscan.io key, the click warning can show a screenshot of where a link lands, taken privately in urlscan's sandbox.
- **Streaks, badges and a Scam Spotter certificate** for families: weeks of protection, scams caught and the best quiz score, counted on your device; a printable certificate for a perfect quiz.
- **Precision of every check** in the benchmark: how often each one fires on phishing and on real mail.
- **Safari build (preview):** `build:safari` and an Xcode project for macOS and iOS. Not yet tested in Safari.
- **Website redesign:** a live demo running the real engine in the browser, a hero animation of a stopped click, Scam watch (real cases taken apart), a searchable guide sidebar, WebP screenshots (60% smaller) and a self-hosted font.

## [0.6.0] - 2026-11-16

### Added
- **OpenSSF Scorecard** runs weekly and on every change to `main`, with a badge in the README. Every GitHub Action is pinned to an exact commit, and workflows only get write access on the jobs that need it.
- **Why each permission:** a [permissions page](docs/PERMISSIONS.md) explaining what every permission is for, what it could allow, and how to check your copy.
- **Reproducible releases:** `scripts/verify-release.mjs` and a workflow check that every file in a published release is identical to a build from source. v0.5.1 verified for Chrome, Edge and Firefox.
- **Detection rules as YAML** (`extension/rules/`): add a scam pattern without TypeScript. Seven to start: tax refunds, parcel fees, crypto giveaways, advance-fee, sextortion, mailbox quota and voicemail lures.
- **Practice: spot the scam.** A 10-email quiz of realistic made-up scams and real emails; after each answer, the lesson and Unmask's own explanation. For families, schools and team training.
- **Family mode:** on High risk emails, "Open anyway" and "Reply anyway" become **Ask <helper>**, a ready-written email to someone you trust, from your own mail app. Settings can be locked with a PIN.
- **See a warning before the first real one:** a welcome tab on install checks a made-up scam email, and an empty panel has **See an example phishing email**. Managed installs can turn the tab off with the `skipWelcome` policy.
- **This week, Unmask checked 42 emails and stopped 1 risky click:** a weekly summary in the empty panel, counted only on your computer.
- **Optional on-device AI (Chrome):** Chrome’s built-in model reads the email on your computer, says what it asks you to do (pay, sign in, call a number…) and explains the verdict in plain words. Off by default; nothing is sent anywhere, and it can never make an email High risk on its own.
- **Public benchmark**: the detection rate on 400 real phishing emails and the false-alarm rate on 4,150 real legitimate emails, measured in CI on every change and attached to every release. See [Benchmark](docs/BENCHMARK.md).
- **Was this right?** at the end of the summary: report a wrong verdict as a pre-filled GitHub issue, sharing only the verdict, the checks that fired and, if you choose, the sender's domain.
- **Calendar-invite phishing.** Invites (`.ics` files and the invite inside an email) are read: links to sites that aren't meeting services, payroll, password or payment lures, callback numbers, and an organiser from a different organisation than the sender. Their links get the usual checks.
- **Looks inside SVG images and HTML attachments:** scripts, redirects, login forms hidden in `<foreignObject>`, pages hidden in base64, file smuggling, CAPTCHA gates and built-in email addresses. SVG files padded with comments or a DOCTYPE are recognised too.
- **Fake job offers:** task scams, fake-cheque "equipment" purchases, fees, requests for bank or ID details, and interviews moved to Telegram or WhatsApp.
- **QR codes drawn without an image** (table cells or block characters) are decoded and their links checked.
- **Trace redirects now says what the final page is:** a fake Microsoft, Google or Okta sign-in, the real sign-in relayed through another server (adversary-in-the-middle kits such as Tycoon2FA that get past MFA), and CAPTCHA gates in front of login pages. Works in the built-in tracer and the redirect-trace server.
- **Hacked contacts:** a known sender's first-ever file-share or sign-in link, and emails sent in the middle of their night, are flagged.

### Fixed
- **Plain words for every new check:** the Summary's plain-language reasons now include the newer checks (ClickFix, fake jobs, calendar lures, SVG smuggling, rules) instead of "Several things about it are typical of scam emails".
- **Development dependencies patched:** `yaml` 2.9.1 (GHSA-48c2-rrv3-qjmp) and `fast-xml-parser` 5.12.0 through an override (GHSA-474x-hrwr-fgx4). Neither is shipped in the extension; `pnpm audit` is clean.
- **Fewer false alarms on real mail (13.9% → 6.0% on the benchmark):** newsletter search and sign-up boxes, mailing lists that reply to the list, a newsletter's own click tracker, and email addresses spelt in character codes are no longer treated as phishing. JavaScript in an email is now a low-weight note.

## [0.5.1] - 2026-11-07

### Added
- **Trust senders from your inbox in one click.** The protection list suggests people who email you often and whose emails were signed by their own domain. Trust one, or all of them at once.
- **Free for teams:** an IT admin can push one protection list to every browser by policy (Google Admin, Group Policy, Intune, a Mac profile, Firefox policies). It shows in Settings as "From your organisation". See [For teams](docs/TEAMS.md).
- [Roadmap](ROADMAP.md) and [governance](GOVERNANCE.md), and a GitHub Sponsors link.
- **Copy for IT admin:** copies your protection list in the format Google Admin's "Policy for extensions" box expects.
- **Step-by-step teams guide** on the website, with screenshots: sharing a list as a file, rolling Unmask out from Google Admin, Group Policy, Intune, a Mac profile or Firefox, checking it worked, and where reports land. See [For teams](docs/TEAMS.md).

### Fixed
- **Phishing lists showed "PhishTank returned HTTP 403".** PhishTank blocks many lookups from browsers and has closed sign-ups; Unmask now says so and shows the free URLhaus key guide straight away.
- **Look-alike redirect hosts.** A link through `evilyoutube.com` or `notlinkedin.com` is no longer labelled as a YouTube or LinkedIn redirect.
- **Redirect targets are decoded once.** A page whose refresh URL contains `&amp;#47;` is now followed to the URL it actually names, in the extension and in the trace backend.

### Security
- Updated `joi` to 18.3.1 (GHSA-4528-x5fx-h6hg). It is only used by a test tool, so the extension itself was never affected.
- Dependency updates: hono, postal-mime, tldts, WXT, Vite tooling, Playwright and TypeScript 7, plus newer GitHub Actions.

## [0.5.0] - 2026-11-07

### Added
- **Documents tab: look inside every attachment, on your computer.** PDFs are read the way `pdfid` and `pdf-parser` do (keyword counts including keywords hidden in compressed object streams or written with `#xx` escapes, objects, actions, JavaScript, embedded files, links that cover a whole page, metadata). Word, Excel and PowerPoint files are taken apart (remote templates, hyperlinks with their visible text, fields and formulas, hidden sheets and slides, ActiveX, embedded objects, "Enable editing" lure text). VBA macros are decompressed and analysed, including Excel 4.0 macro sheets; legacy Office containers, RTF objects, nested archives, indicator extraction and base64 decoding are covered too. Findings are explained in plain words and tagged with MITRE ATT&CK. See [File forensics](docs/FILE_FORENSICS.md).
- **Hash-only malware lookups:** Hybrid Analysis and MalwareBazaar join VirusTotal. Only a file's SHA-256 is sent, on click.
- **Link lookups on PhishTank (no key) and URLhaus (free abuse.ch key)**, per link on the Links tab and for every link found inside a file.
- **Shared Google Docs, Sheets, Slides and Drive files** can be read anonymously and analysed like an attachment.
- **Investigation reports** in PDF, Word, HTML and STIX 2.1, for leaders (plain language) and security teams (full technical detail, ATT&CK mapping, defanged indicators, hunting queries, a containment checklist), with optional case details, TLP marking and the original message's hash. See [Reports](docs/REPORTS.md).
- **Example reports from real phishing emails** under Reports on the website and in the docs (a fake Binance withdrawal, a fake COLDCARD advisory and a fake gift-card survey), built from the public phishing_pot collection with the original emails not redistributed. See [Real examples](docs/REPORTS.md#real-examples).
- **Detection from real phishing:** invisible variation-selector characters, several look-alike words in a subject, and hardware-wallet makers (Coinkite/COLDCARD, Ledger, Trezor, Kraken) are now caught. A corpus harness measures Unmask against a folder of real phishing emails (343 → 346 of 400 caught in the first run).

### Changed
- **Files are never uploaded.** The VirusTotal "Upload file…" button is gone; lookups use the file's hash only.

### Fixed
- **The Peek button disappeared on emails with an Unsubscribe link:** Gmail rebuilds those rows on hover, which removed the button, and the removal was mistaken for Unmask's own change. It now comes back, and hovering a row re-checks it.

## [0.4.0] - 2026-10-25

### Added
- **HTML entity and encoding tricks:** words spelt letter by letter in character codes (`&#80;&#97;&#121;…`), link addresses written in codes or with `%`-encoded host letters, words split by soft hyphens and zero-width spaces, and body words mixing alphabets.
- **Landing-page screenshots from private sandbox scans:** the urlscan.io screenshot is fetched with your key, shown in the Links tab with **Save screenshot**, and where the link lands is added to the reports.
- **How Unmask analyses an email:** a new documentation and website page explaining every step in SOC order, how each result is reported, and what is sent where, with new screenshots.
- **Header forensics, the way analysts read them.** The delivery path (`Received` headers) is parsed hop by hop, and only the hops your own provider wrote are trusted; out-of-order times, mail sent straight from a workstation and senders with no DNS name are flagged.
- **Fake "passed" stamps are ignored.** An `Authentication-Results` header naming Google, Microsoft, Yahoo or Apple when they never handled the email is reported and not used.
- **DKIM checked by Unmask itself.** Body hashes are recomputed locally (changed after signing, content added past an `l=` limit, a second Subject or From added on top), and with online checks on, each signature is verified with the signer's public key (RSA-SHA256, RSA-SHA1, Ed25519). Signatures naming keys that don't exist, withdrawn and weak keys are flagged. The Headers tab lists every signature and the ARC chain.
- **DKIM replay detection**, modelled on the 2025 Google OAuth-alert campaign: an old genuine signature, a recipient other than you, a forwarding service and a pass at an earlier ARC hop together.
- **How the email was built:** two From headers, gmail.com/Outlook.com/Yahoo senders whose Message-ID was made elsewhere, spam tools and web scripts, "Re:" subjects that reply to nothing, names spelt with look-alike letters or invisible characters.
- **Attack techniques:** callback scams, abused notification platforms (PayPal invoices, DocuSign, Google shares…), device-code and OAuth consent lures, ClickFix, locked archives sent with their password, phishing-kit links carrying your address, image-only emails, more abused hosting services.
- **Sender DNS posture:** SPF `+all`/`?all`, DMARC `p=none`, and certified BIMI logos.
- **Who runs the sending server** (optional, off by default): reverse DNS and network owner of the server that delivered the email, flagging home connections and rented servers.
- **Sender fingerprints:** a known sender who suddenly signs, routes or builds their email differently, or asks for replies elsewhere for the first time.
- **What this looks like:** the Summary names the kind of attack with a confidence, and lists what Unmask couldn't check.
- **Copy analyst write-up** and **Copy indicators** (defanged) in Report or export; the JSON and PDF reports include the assessment and forensics.
- **Look-alike letters from Unicode's confusables list** (UTS #39, about 1,600 characters).
- A labelled corpus of phishing and legitimate emails that every check is measured against in CI.

### Changed
- **urlscan.io sandbox scans are always private**: only your key can see them, never urlscan's public feed or search, and never urlscan Pro for its partners. The visibility setting is gone.
- **Submitting an unknown link to VirusTotal asks first**, because submitted links become visible to VirusTotal's customers (file uploads already asked).
- Indicator lists give each link's exact host, not its registrable domain, so blocking them can't block a whole platform such as `pages.dev`.
- Reassuring signals (DMARC pass, a known sender) no longer offset a high or critical red flag.
- A DKIM failure is only a note when DMARC still passed (mailing lists); Reply-To on verified share and invite notifications isn't counted.

## [0.3.4] - 2026-10-20

### Added
- **See where each tracking pixel is.** The Privacy tab lists every pixel with its service, full address, why it counts as a pixel, and where it sits: image number, how far through the visible text, the words just before and after it, and whether it's inside a hidden block. **Show it in the safe view** opens the Body tab with a red tag at that exact spot. With the email open in Gmail, hovering a pixel labels its spot there.

### Fixed
- **Load remote images** in the Body tab also loaded tracking pixels, which told the sender you opened the email. Tracking pixels now stay blocked; the switch says so, and its warning now says images load straight from the sender's servers (so they see your IP address).

## [0.3.3] - 2026-10-20

### Fixed
- **Simple mode hid the tabs**, so Sender, Links, Files, Body, Privacy and Headers couldn't be opened from the Summary. The tabs are now always shown; simple mode only folds the technical red flags on the Summary. The end-to-end test checks all seven tabs and the Headers tab in both modes.

## [0.3.2] - 2026-10-20

### Fixed
- **The Peek card said "no trackers" for emails that have trackers.** Its preview label "(no images, no trackers)" meant *nothing was loaded*, but read as *the email has none*. The card now lists exactly what the email contains (tracking pixels, remote images, click-tracked links) and says that Peek loaded none of them, and that opening it in Gmail will.
- **"No red flags found" above a list titled "Red flags".** A clean verdict with minor points is now **Low risk**, and its list is **Worth knowing**. "No red flags" appears only when there is nothing to point out. The plain summary says "Nothing serious found. Worth knowing:" instead of "Nothing looks wrong" followed by warnings.
- The Summary chip says what the trackers are, for example "1 pixel · 24 tracked links", instead of adding them into one number.
- The side panel no longer says a peeked email's trackers "haven't fired" after you open that email in Gmail; it says Gmail has loaded its images.
- Privacy wording corrected: in Gmail, images load through Google's proxy, so senders learn *that* and *when* you opened an email, not your IP address.
- "Replies go to a different address" names the address instead of calling it "a stranger", and is medium (not high) when the sender's domain is verified. Free forms and hosting links (Typeform, Google Forms, Notion) are a low note on their own.

## [0.3.1] - 2026-10-20

### Fixed
- **Peek buttons were invisible in real Gmail.** They sat after the sender's name, inside Gmail's fixed-width sender column, which cut them off for longer names. They're now at the start of the subject, where Gmail shows its own labels. The end-to-end test now copies Gmail's real inbox layout and checks every button is visible and clickable.
- **False alarms on legitimate links and newsletters:** `research.meta.ai` flagged as "not a Meta domain"; link text like `CLAUDE.md` read as a website; brands' own country and product domains (`google.co.in`, `amazon.de`, `paypal.de`, `meta.ai`) treated as lookalikes; everyday words (a person called Chase, `apple-farm.com`, `wise-owl.org`) treated as brand claims; real words treated as typos (`finance` vs Binance, `revolt` vs Revolut); newsletters showing a company's logo flagged as fakes; LinkedIn's `lnkd.in` and Google's `docs.google.com` flagged in those companies' own emails. A 100-case accuracy corpus of real links, senders and phishing patterns now guards against this.
- **urlscan.io "taking too long":** results of unlisted and private scans were fetched without the API key, so they could never be found. A scan still running after 2.5 minutes now shows a link to its report instead of an error.

## [0.3.0] - 2026-10-20

### Added
- **All protection inside Gmail is on by default**, including checking new emails before you open them; settings saved by older versions are switched on once. Simple mode moved to Settings → Appearance. The panel shows how many emails have a Peek button, and Settings shows the version (now 0.3.0).
- **Peek:** a button on every Gmail inbox row checks the email without opening it. You see the verdict, plain reasons and a text-only preview; images and trackers never load. *Read it safely in Unmask* opens the full report, still unopened. Optional automatic checks of unread emails.
- **Plain words and simple mode:** an "In plain words" card (one sentence, everyday reasons, what to do) on every report and in the Gmail banner; simple mode hides the technical details until asked.
- **Your protection list:** companies you use, people who might be impersonated and trusted senders, with critical warnings for anything imitating them. One-click *Trust this sender* / *Protect name*. Export and import as a file to set it up for a family or team.
- **Warnings inside Gmail:** a red or amber banner above risky emails, risk badges next to risky senders in the inbox list, *"Wait, this link goes to …"* before risky links, and a warning when Reply would go to a different address. Works without opening the panel.
- **Sender history** kept only on your device: first-contact warnings, "your PayPal emails usually come from paypal.com", and a contact's name used from a different address.
- **QR-code phishing:** QR codes in images and PDFs are decoded and their links checked.
- **Payment fraud (BEC):** changed bank details, payment and gift-card requests, secrecy openers.
- **Looking inside attachments:** links in PDFs, Office macros and remote templates, ZIP file lists, and a safe preview of HTML attachments.
- **Fake brand logos**, by asset host, alt text or image fingerprint.
- **Domain intelligence:** first TLS certificate from Certificate Transparency (crt.sh) and MX/SPF/DMARC records (dns.google).
- **Report or export:** Gmail's Report phishing, APWG, Netcraft, Google Safe Browsing and PhishTank, plus PDF, JSON and .eml downloads.
- **Outlook on the web** support.
- **Firefox and Edge** builds.
- Website 404 page.
- **Screenshots of every new feature** in the README and on the website, made from the real extension by `pnpm --filter unmask-extension screenshots`.
- **Changelog** page on the website.
- **One-click redirect tracing inside Unmask**: no server needed. It follows HTTP, meta-refresh and JavaScript redirects in the background without cookies, blocks local-network targets, and asks for its optional permission once.
- **VirusTotal "Scan it now"** for links VirusTotal has never seen.
- **Hover a URL in the Plain text view** to outline that link in the Gmail email.
- **Copy all headers** and **Copy delivery path** buttons.
- **Theme switch** (System / Light / Dark) in the header and in Settings → Appearance.
- **Website** at praneeth132006.github.io/Unmask and a **GitHub Wiki**, both generated from the docs; README quick start.

### Fixed
- **Peek buttons and inbox badges never appeared in a busy Gmail inbox.** Gmail changes the page constantly, and the inbox scan waited for a quiet moment that never came. It now runs at least every 1.5 s, and puts back buttons Gmail wipes when it redraws a row. The panel's "follow the open email" had the same delay.
- Hovering a file pointed at the wrong attachment in Gmail when names were similar or repeated; it now outlines exactly one tile, matched by name, shortened name or position.
- **Send file to VirusTotal** says clearly that the file goes straight from the email (no download needed) and which files not to share.
- A QR code pointing to the same address as a link in the same PDF was hidden on the Links tab.
- A ZIP whose contents were listed still said "contents could not be checked".
- Redirect tracing could miss the first redirects on a busy computer.
- Headers tab: the copy buttons no longer touch the delivery path, and each is one clear button.
- Chrome refused to load a content script containing U+FFFF; the build now fails if that ever happens again.

### Changed
- New palette: charcoal and greys with lime/olive accents, red reserved for warnings; green logo.
- Tabs wrap onto two rows so all seven are always visible.

## [0.2.1] - 2026-10-19

### Fixed
- **"Uncaught Error: Extension context invalidated"** on `chrome://extensions` after Unmask was reloaded or updated while Gmail was open. The Gmail script now detects that it's orphaned and shuts down without calling extension APIs.
- **Security:** two ReDoS bugs, where crafted HTML could freeze the panel or tie up the trace server, are fixed with linear-time parsing. The safe view now also removes `<link>` prefetch hints, all `<meta>` tags, `<noscript>` and `ping`, and turns off DNS prefetching. Only real images are inlined from `cid:` parts. The trace server's rate limit no longer trusts a spoofable `X-Forwarded-For`. Files over 40 MB are refused instead of freezing the panel.

### Added
- [Free limits and costs](docs/LIMITS_AND_COSTS.md) for VirusTotal, urlscan.io, RDAP and Vercel, also shown in the setup cards and Settings.
- End-to-end tests that load the built extension in Chromium (`pnpm test:e2e`, run in CI); CodeQL and Dependabot.
- Code of conduct, issue and PR templates, expanded security policy; licence notices inside the extension zip.
- Clearer install guide: which file to download, how to check the folder, common errors, updating without losing settings.

### Changed
- urlscan.io *Private* visibility is labelled correctly as available on the free plan (50 a day).

## [0.2.0] - 2026-10-19

### Added
- **Hover to highlight:** hovering a finding, link, attachment or the sender outlines the matching part of the open Gmail message and scrolls it into view. Pressure phrases are marked word by word.
- **Click to jump:** clicking a finding opens its tab focused on that item; **Back to summary** returns to the same finding.
- **Guided setup** for VirusTotal and urlscan.io, shown where the key is needed, with links to the exact pages and **Save & test** validation. Settings shows each service as *Connected* or *Not set up*.
- **Privacy tab** with tracking-pixel and click-tracking detection for ~40 services.
- Summary chips for sender, links, files and trackers.
- New logo and icons.
- Full documentation: user guide, checks reference, architecture, backend, contributing.
- Prebuilt `unmask-chrome-<version>.zip` on GitHub Releases, so Unmask installs without Node or pnpm.
- CI on every push and pull request (tests, typecheck, build).

### Changed
- Clean redesign with design tokens for light and dark mode; pinned pill tabs with warning dots.
- Redirect tracing moved under **Settings → Advanced**, with **Use local server**.
- The build now outputs to a visible `build/unmask-chrome` folder.

### Fixed
- **Reading messages from Gmail.** *Show original* needs Gmail's session token, and Gmail's Trusted Types policy blocked `DOMParser`. Unmask now reads the token, tries *Download original* first, parses the page without `DOMParser`, falls back to the background worker, and shows per-URL diagnostics if everything fails.
- Fewer false alarms on legitimate mail: `.html` pages aren't "downloads", the sender's own click-tracking redirects aren't flagged, a single urgency word weighs less, and short hidden preview text no longer scores.

## [0.1.0] - 2026-10-19

### Added
- Side panel for Gmail with risk score, verdict and plain-language findings.
- Checks for sender authentication (SPF/DKIM/DMARC), identity tricks, look-alike domains (50+ brands), links, attachments, hidden text and pressure language.
- Safe body view, delivery path from `Received` headers, raw headers.
- VirusTotal (hash lookup and opt-in upload), urlscan.io sandbox scans, RDAP domain age.
- Redirect-trace backend with SSRF protection.
- `.eml` file and pasted-source analysis for other mail apps.
