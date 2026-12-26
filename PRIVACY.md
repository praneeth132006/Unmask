# Unmask privacy policy

_Last updated: 26 December 2026_

Unmask is a browser extension that analyses emails for signs of phishing. It is designed so your email content stays on your computer.

## What stays on your device

- **Highlighting.** When you hover a finding, Unmask adds a temporary outline to the email in your Gmail tab and removes it when you move away.
- **Tracker detection.** Tracking pixels are found by reading the email's HTML locally. Unmask never loads them.
- **Email content.** When you open an email in Gmail, Unmask downloads that email's raw source from Gmail (using your existing Gmail session in the same tab) and analyses it inside the extension. In Outlook on the web it reads the open email from the page instead. This happens whenever an email is opened, so the warnings inside Gmail and Outlook work without the panel. The email's headers, body and attachments are never sent to the Unmask developers or to any Unmask server.
- **Images and QR codes.** Images that are part of the email (attachments, inline and embedded images, images inside PDFs) are decoded on your computer to read QR codes and compare logos. Remote images are never downloaded.
- **Attachments.** PDFs, Office files, archives and HTML files are read as bytes to find links, macros and file lists. Nothing is opened or run.
- **Sender history.** To warn about first contact and impostors, Unmask keeps a list of the addresses and display names that have emailed you, with counts and dates, and for each sender how their emails are usually built (the signing domain, the mail service that delivered them, the Message-ID domain, the mail program and any Reply-To domain), in extension storage. It is never uploaded. Turn it off or press **Forget all** under Settings → Privacy. Emails opened from files and high-risk emails are not added.
- **Your protection list.** The companies, people and trusted senders you add are stored in extension storage and used only for checks on your computer. **Export list** saves them to a file on your computer; Unmask never sends the list anywhere.
- **Peek.** Clicking Peek, or "Check new emails before I open them" (on by default, up to 15 unread emails per list view), downloads that email's source from Gmail, using your Gmail session, exactly like opening the panel on an open email. The email is analyzed locally and only its text is shown; images and links in it are never loaded.
- **Recent verdicts.** The risk level of the last 1,000 conversations you opened is kept in extension storage so the inbox list can show badges.
- **Reports.** PDF, JSON and .eml exports are created in your browser and saved to your Downloads folder. Report buttons open Gmail's own report dialog, a compose window or a web form for you to send yourself; Unmask sends nothing.
- **Settings and API keys** you enter are stored in your browser's extension storage (`chrome.storage.local`) and never leave your device except as described below.

**Optional on-device AI.** If you turn on *Let Chrome’s on-device AI read emails*, the email’s text is read by Chrome’s built-in model (Gemini Nano) on your computer. It is not sent to Google or anyone else. Chrome downloads the model itself, once, after you click.

**Family mode.** The helper's name and email, and a salted fingerprint of the Settings PIN, are stored in this browser. *Ask* only opens a draft email in your own mail app; Unmask sends nothing.

**Weekly summary.** Unmask counts, in this browser only, how many emails it checked, warned about, and how many risky clicks and replies it stopped, for the last two years. Message ids are kept only as short one-way tags so an email isn't counted twice; no addresses, subjects or content are stored.

**Yearly recap.** For risky emails, the weekly counts also keep the name of the brand the email pretended to be (for example PayPal) and the kind of trick, so *Your year with Unmask* can show them. No addresses, subjects or content. The picture is made in your browser and goes only where you share it.

**Scam radar.** Unmask downloads a public list of scam fingerprints from `praneeth132006.github.io/Unmask/feeds/radar.json` a few times a day (the same file for everyone; GitHub Pages sees your IP address, as with any visit) and compares emails with it on your computer. Nothing about your email is sent. Turn it off under Settings → Privacy.

## What is sent, and only when

| Data | Sent to | When |
|---|---|---|
| The sender's domain name (e.g. `example.com`) | rdap.org and the domain's registry | Automatically when an email is analysed in the panel, unless you turn off "Check how old the sender's domain is" in Settings (in Firefox: only after you turn it on), or when you click **Check domain age** |
| The sender's domain name and up to three link domains | crt.sh (Certificate Transparency search) | Automatically when an email is analysed in the panel, unless you turn off "Check certificate history and mail records" (in Firefox: only after you turn it on). Well-known brands and webmail providers are skipped |
| The sender's domain name | dns.google (Google Public DNS over HTTPS), to read its MX, A, AAAA, SPF, DMARC and BIMI records | Automatically when an email is analysed in the panel, unless you turn off "Check certificate history and mail records" (in Firefox: only after you turn it on) |
| The IP address of the server that delivered the email to your provider (read from the email's delivery path; never your own IP) | dns.google, for its reverse DNS name and its network owner (Team Cymru's public IP-to-ASN DNS zone) | Only if you turn on "Check who runs the sending server" in Settings. Off by default |
| The DNS name of each DKIM signing key in the email (e.g. `s1._domainkey.example.com`) | dns.google, to fetch the public key and verify the signature on your computer | Automatically when an email is analysed in the panel, unless you turn off "Check certificate history and mail records" (in Firefox: only after you turn it on) |
| A request to the link itself (no cookies, never opened in a tab) | The link's website, and each site it redirects to | Only when you click **Trace redirects** (built-in tracing). The sites see your IP address, as with any visit. If the link holds your address or a code that may stand for you, Unmask asks first and can leave it out |
| One link's URL | Your own trace server | Only if you chose **My own server** in Settings and click **Trace redirects** |
| Your API key, to check it works | The service the key belongs to: VirusTotal, urlscan.io, Hybrid Analysis or abuse.ch | When you click **Save & test** while setting up a key |
| One link's URL | urlscan.io, using your API key, as a **private** scan that only your key can see (never public, never shared with urlscan's partners) | Only when you click **Sandbox scan** on that link |
| One link's URL | VirusTotal, using your API key: a lookup of what VirusTotal already knows, which publishes nothing | Only when you click **VirusTotal** on that link |
| One link's URL, submitted for a fresh scan | VirusTotal. **Submitted links become visible to VirusTotal's customers.** | Only when VirusTotal has never seen the link, you click **Scan it now**, and confirm a warning |
| One link's full URL | PhishTank (checkurl.phishtank.com), and URLhaus (urlhaus-api.abuse.ch) if you added an abuse.ch key | Only when you click **Phishing lists** on that link |
| An attachment's SHA-256 hash | VirusTotal, using your API key | Only when you click **Check on VirusTotal** |
| An attachment's SHA-256 hash | Hybrid Analysis (www.hybrid-analysis.com) or MalwareBazaar (mb-api.abuse.ch), using your own key | Only when you click that service's button on the **Documents** tab. |
| The verdict, the score, the ids of the checks that fired and the Unmask version; the sender's domain only if you tick it | GitHub (github.com), in a new tab with the "Wrong verdict" form filled in. GitHub receives these details when the page opens; they become public only if you submit the form under your own account | Only when you click **No, it got this wrong** and then **Report on GitHub** (or copy the text yourself) |
| One-way fingerprints of a risky email (codes made from its link domains, sender domain, attachment hashes, subject shape and layout), and the brand it faked | GitHub (github.com), in a new tab with the report filled in. GitHub receives the codes when the page opens; they become public, with your GitHub name, if you press Submit | Only when you click **Report on GitHub** under *Warn other Unmask users*. The codes don't show a website's name, but someone who already suspects a website can test whether its code is there |
| A link to a Google Doc, Sheet, Slides or Drive file | Google (docs.google.com, drive.google.com), anonymously: no cookies, not signed in as you | Only when you click **Look inside** and allow access. The shared copy is downloaded and read on your computer. |

**Unmask never uploads a file anywhere.** Files are read on your computer; only their hashes are ever sent, and only when you click.

These third-party services have their own privacy policies:
[VirusTotal](https://docs.virustotal.com/docs/privacy-policy), [urlscan.io](https://urlscan.io/about/privacy/), [rdap.org](https://about.rdap.org/), [crt.sh](https://www.sectigo.com/privacy-policy), [Google Public DNS](https://developers.google.com/speed/public-dns/privacy).

## What is kept on this computer

| What | Details | How to remove it |
|---|---|---|
| Settings and API keys | Kept as you typed them, not encrypted. The keys are stored apart, and Unmask's scripts inside Gmail and Outlook never load them. Anyone who can use this computer's account can read them | Settings, or remove the extension |
| Who emails you | Address, display name, counts, dates, how their emails are usually built, and a one-way code for each bank account they gave (never the account number); at most 5,000 senders | Settings → Privacy → **Forget all** |
| Recent results | For the last 1,000 conversations: the conversation's id, the verdict, up to three reasons and the risky links | Settings → Privacy → **Delete what it remembers** |
| Weekly counts | Numbers, imitated brand names and kinds of trick, for two years | Settings → Privacy → **Delete what it remembers** |
| Your protection list, family helper and PIN fingerprint | What you entered | Settings |
| Answers from public registries | A website's age, certificates and mail records, for up to 30 days, so the same question isn't asked again | Settings → Privacy → **Delete what it remembers** |
| Warnings you hid | The ids of up to 300 emails | Settings → Privacy → **Delete what it remembers** |
| Family log | In family mode only: the last 50 times a High risk email was opened or a risky click or reply was stopped, with the sender's address and the date | Settings → Privacy → **Delete what it remembers** |
| Websites you trusted, wrong PIN tries, the helper's phone number | What you entered or clicked | Settings → Privacy → **Delete everything** |
| Report details | The analyst name and organisation you typed for reports | Settings → Privacy → **Delete what it remembers** |

**Delete everything** in the same place clears all of it at once, and so does removing the extension.

In a **private (incognito) window**, if you allow Unmask there, it checks emails but adds nothing to these lists.

## The add-ins, the command-line tool and the website

- **Outlook add-in.** The open email is read and checked in the add-in's own pane. The pane itself loads from `praneeth132006.github.io` and Microsoft's Office library from `appsforoffice.microsoft.com`; neither receives the email.
- **Gmail add-on.** Runs in Google Apps Script inside your Google account. It makes no outside requests and logs no errors to the publisher.
- **Command-line tool.** Checks files on your computer without the network. Only `unmask domain` goes online: it sends the domain you type to dns.google.
- **Website.** *Try it live* and *Check a message* run in your browser. *Is your domain spoofable?* sends the domain you type to dns.google. A message shared to the installed page from another app is handed over on your phone and never sent.

## The redirect-trace backend

If you run or deploy the open-source backend in this repository, it receives one URL per request, follows its redirects, returns the result, and does not log or store the URL. If you point Unmask at someone else's backend, their policy applies.

## Permissions

The [permissions page](docs/PERMISSIONS.md) explains each one in more detail: what it could technically allow, why nothing narrower works, and how to check what your copy has.

## No tracking

Unmask has no analytics, no advertising, and no accounts. It does not sell or share data.

## Your rights

The project keeps no data about you, so there is nothing to request from it. What Unmask saved is in your browser, and you can see and delete it there. Data you chose to send to another service is covered by that service's policy, and requests go to them. Public GitHub reports can be edited or deleted by the person who posted them.

## Contact

Questions: open an issue at https://github.com/praneeth132006/Unmask/issues. Issues are public, so leave personal details out. For something private, use [a private security report](https://github.com/praneeth132006/Unmask/security/advisories/new).
