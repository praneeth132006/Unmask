# Data protection sheet

For schools, companies and public bodies that need something to file. It describes the browser extension; the [privacy policy](../PRIVACY.md) covers everything in more detail, and the [permissions page](PERMISSIONS.md) explains each browser permission.

| Question | Answer |
|---|---|
| Who makes it | An independent open-source project, MIT licence: [github.com/praneeth132006/Unmask](https://github.com/praneeth132006/Unmask) |
| Does the maker receive personal data? | No. There is no Unmask server, account, analytics or crash report |
| Where are emails analysed? | In the browser on the employee's own computer |
| Who controls what is stored in the browser? | Your organisation, like other data on its computers. As the project receives none of it, it doesn't process data on your behalf. Whether you still need an agreement or assessment is for your data protection officer to decide |
| Certifications (ISO 27001, SOC 2) | None |
| How to check these claims | Read the code, and compare the published package with a [build from source](../CONTRIBUTING.md#verify-a-release-yourself) |
| Security problems | [Security policy](../SECURITY.md) |

## Every outside request

| Service | What it receives | When | Policy to turn it off |
|---|---|---|---|
| rdap.org | A domain name | Automatic when an email is analysed in the side panel | `settings.autoDomainAge: false` |
| crt.sh, dns.google | Domain names, and the names of signing keys | Automatic when an email is analysed in the side panel | `settings.domainIntel: false` |
| dns.google | The sending mail server's IP address | Off by default | `settings.ipIntel: false` |
| praneeth132006.github.io (GitHub Pages) | Nothing about emails; it downloads a public list | A few times a day | `settings.scamRadar: false` |
| VirusTotal, urlscan.io, Hybrid Analysis, abuse.ch, PhishTank | One link or one file fingerprint | Only on a click; most need the person's own key | `disabledServices` |
| The link's own website | A visit from the computer's IP address | Only on **Trace redirects** | `disabledServices: ["trace"]` |
| GitHub, APWG, Netcraft, Google Safe Browsing, PhishTank | A report the person writes and sends | Only on a click | `hidePublicReports: true` |
| Google Docs and Drive | A visit to one shared file, not signed in | Only on **Look inside** | |

In Firefox the automatic lookups are off until the person agrees. These services run in countries of their own choosing; check their policies if that matters to you. See [Teams: fix settings for everyone](TEAMS.md#fix-settings-for-everyone).

## What is stored, and for how long

All of it is in the browser's extension storage on that computer, not encrypted by Unmask. Removing the extension deletes it.

| What | Limit |
|---|---|
| Who emails this person: address, name, counts, dates, how their mail is usually built | 5,000 senders, newest kept |
| Results: conversation id, verdict, up to three reasons, risky links | 1,000 conversations |
| Weekly counts, without addresses or subjects | Two years |
| Answers from public registries | 30 days, 400 answers |
| Family mode log | 50 entries |
| Settings, API keys, protection list | Until changed |

`settings.senderHistory: false` stops the first list from growing. The person can delete all of this under Settings → Privacy.

## Known limits

- It warns; it doesn't block or delete mail. On phishing emails it was never tuned on, it caught about 8 in 10, and about 6 in 100 ordinary emails got a warning. [How that was measured](BENCHMARK.md).
- In Outlook on the web it can't see the email's technical headers, so it can't prove who sent it.
- It hasn't had an outside security audit.
