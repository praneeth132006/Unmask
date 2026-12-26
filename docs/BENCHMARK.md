# Benchmark: how often Unmask is right

A phishing checker is only useful if it catches phishing **and** stays quiet on real mail. Unmask is measured on both, with public corpora, on every change to `main`. The numbers below come from that run; every release attaches its own copy (`benchmark.md` and `benchmark.json`) to the [release page](https://github.com/praneeth132006/Unmask/releases).

## Latest result

| | Emails | Result |
|---|---|---|
| Phishing Unmask was never tuned on ([phishing_pot](https://github.com/rf-peixoto/phishing_pot)) | 400 | **82.5% caught** (330; likely 78.5 to 85.9%): 149 High risk, 181 Suspicious |
| Phishing used while improving the checks (same collection) | 400 | **90% caught** (360; likely 86.7 to 92.6%): 219 High risk, 141 Suspicious |
| Real legitimate email from 2002 ([SpamAssassin public corpus](https://spamassassin.apache.org/old/publiccorpus/)) | 4,150 | **6.2% false alarms** (258; likely 5.5 to 7%): 18 High risk, 240 Suspicious |
| Speed | 4,950 | median 1.5 ms per email, slowest 499 ms, 0 errors |

**The first row is the one to quote.** Those emails were never looked at while checks were written, so they are the closest thing here to scams you haven't received yet. The second set was used to find and fix misses, so it flatters Unmask.

A **false alarm** is a legitimate email rated *Suspicious* or *High risk*. A phishing email counts as **caught** when it is rated *Suspicious* or *High risk*. "Likely" is the 95% range (Wilson interval) for a sample of this size.

Counting near-identical emails of one mass mailing once: 312 of 382 campaigns caught in full (81.7%).

### False alarms by kind of mail

| Legitimate folder | Emails | Suspicious | High risk |
|---|---|---|---|
| `easy_ham` | 2,500 | 4% (101) | 0.1% (2) |
| `easy_ham_2` | 1,400 | 3.1% (43) | 0.1% (2) |
| `hard_ham` | 250 | 38.4% (96) | 5.6% (14) |

`hard_ham` is marketing mail that looks like spam. Most of the false alarms come from it.

### What a warning means for you

How often a warning is right depends on how much of your mail is phishing. In an ordinary inbox very little is, so even a good checker is wrong more often than its catch rate suggests:

| If this share of your mail is phishing | A High risk mark is right | Any warning is right |
|---|---|---|
| 50% | 99% | 93% |
| 5% | 82% | 41% |
| 1% | 47% | 12% |
| 0.1% | 8% | 1% |

These use the first row's catch rate and the 2002 false-alarm rate. On modern mail with sender verification the false-alarm rate is probably lower, but that has not been measured. The risk score is a sum of evidence, not a probability: 60 does not mean "60% likely to be phishing".

## What it is measured on

- **Phishing:** 800 samples of [phishing_pot](https://github.com/rf-peixoto/phishing_pot), real phishing emails collected by honeypots: bank, crypto-wallet, tax-refund, prize and invoice scams in many languages. The first 400 by number are the set checks were improved on. The other 400 are spread evenly over the remaining 12,000 or so and are never used to change a check. The commit is fixed in `scripts/benchmark/fetch.mjs`, and each run prints one SHA-256 of every email measured (now `2ff75a81d2fa245c…`), so two runs can be compared.
- **Legitimate email:** the SpamAssassin public corpus, `easy_ham`, `easy_ham_2` and `hard_ham`: 4,150 real emails from mailing lists, colleagues, newsletters and marketing. `hard_ham` is legitimate mail that looks like spam, the hardest part for any filter.
- **Modern samples:** the labelled corpus in [`extension/tests/fixtures/corpus`](../extension/tests/fixtures/corpus) (Google Docs shares, bank alerts, GitHub notifications, Zoom invites, job alerts…) must all come out *clear* in every test run, and every phishing sample there must be caught as the right kind of attack.

None of these emails are stored in this repository. `scripts/benchmark/fetch.mjs` downloads them into `.cache/benchmark`, which git ignores.

## Read the numbers with this in mind

- **The legitimate corpus is from 2002.** It has no DKIM or DMARC results and almost no `https://` links, so a few checks that matter today (unencrypted links, a bounce address on another domain) fire on it more than they would on mail you receive now. Most of the remaining false alarms are *Suspicious*, not *High risk*, and come from this. A modern public corpus of legitimate email with full headers doesn't exist, because real inboxes are private; if you can share anonymised legitimate emails, see [Contributing](../CONTRIBUTING.md).
- **phishing_pot is honeypot mail**, so it is heavy on mass phishing and light on targeted business email compromise. The labelled corpus covers those attacks instead, but it is small and written for this project, so it gives no catch rate.
- **Some of the "missed" emails are ordinary spam** (diet, dating and shopping offers) or even genuine mail that landed in a honeypot. They still count as missed.

## What the benchmark has changed

The first run found **13.9%** false alarms (578 emails, 72 rated High risk). Each cause was fixed, with a test, without lowering the detection rate:

- **Search and sign-up boxes** in newsletters were treated like phishing forms. Each form is now judged on its own; only password fields, account, card or identity fields, or an email box that sends your address to someone other than the sender, are high risk.
- **Mailing lists** send replies to the list. A Reply-To that is the list's own posting address is no longer a red flag, except when it points to free webmail, because anyone can add list headers.
- **A newsletter's own click tracker** (for example "Dilbert.com" sent through `unitedmedia.com/Click?…` by unitedmedia.com) is no longer "link text shows one site but goes to another", unless the text names a well-known brand the sender doesn't own.
- **Email addresses spelt in character codes** (`&#102;&#101;…`, the old trick to hide an address from spam harvesters) are no longer read as a disguised link.
- **JavaScript inside an email** is now a low-weight note: mail apps never run it, and it barely helped catch phishing.

That brought false alarms to **6.0%** with **86.5%** of the first 400 caught. Two corrections followed in December 2026:

- A rule that treated every `onmicrosoft.com` address as an imitation of Microsoft was removed, because it called genuine Microsoft 365 mail High risk. It had also inflated the High risk count (286 then).
- The unseen set was added. It showed **74%** caught, well below the published figure. New checks for scam-mailing kits, disguised brand names, throwaway app senders and common lures, written against a third batch of 500 emails, raised it to **82.5%** without changing the false-alarm rate.

## Run it yourself

```bash
pnpm benchmark
```

It downloads the corpora (about 180 MB), analyses every email on your computer and writes `.cache/benchmark/result/benchmark.md` and `benchmark.json`, which lists each false alarm and each missed phish with the checks that fired. In CI the run fails if fewer than 85% of the phishing emails are caught or more than 7% of the legitimate ones raise an alarm.

## Report a mistake

Every panel has a **Was this right?** button. If Unmask got an email wrong, it opens a pre-filled GitHub issue with only what you choose to share: the verdict, the checks that fired and, if you allow it, the sender's domain. The email itself is never sent. Every confirmed mistake becomes a test in [`falsePositives.test.ts`](../extension/tests/falsePositives.test.ts).

## Precision of each check

How often each check fires on the first 400 phishing emails and on the 4,150 legitimate ones. *Precision* is the chance a firing is on phishing if both kinds of mail were equally common, so it is not skewed by the corpora's different sizes. Checks near the top fire most on real mail and are where false alarms come from; a check at 0% never fired on phishing at all in this set. *Too few to say* means it fired fewer than 10 times. The legitimate corpus is from 2002–2005, so `link-no-https` and header checks fire more than they would on today's mail. Regenerated by the benchmark run (`checks.md` in its output); checks that fired fewer than 3 times are left out.

| Check | Fires on phishing | Fires on real mail | Precision |
|---|---|---|---|
| `link-no-https` | 69.5% (278) | 81.3% (3372) | 46.1% |
| `return-path-mismatch` | 20.3% (81) | 69.1% (2867) | 22.7% |
| `received-out-of-order` | 0% (0) | 11% (456) | 0% |
| `fake-reply` | 2.3% (9) | 5.3% (220) | 29.8% |
| `reply-to-mismatch` | 20% (80) | 3.9% (160) | 83.8% |
| `urgency` | 47.8% (191) | 3% (125) | 94.1% |
| `date-old` | 1% (4) | 2.4% (98) | 29.7% |
| `html-form` | 0% (0) | 2.1% (87) | 0% |
| `html-script` | 0.8% (3) | 1.5% (61) | 33.8% |
| `link-tracker-mismatch` | 0% (0) | 1.2% (49) | 0% |
| `webmail-forged` | 0.3% (1) | 0.7% (27) | 27.8% |
| `link-suspicious-tld` | 2.5% (10) | 0.6% (26) | 80% |
| `link-odd-port` | 0% (0) | 0.4% (17) | 0% |
| `link-abused-host` | 2.8% (11) | 0.3% (13) | 89.8% |
| `bec-payment` | 5.8% (23) | 0.3% (12) | 95.2% |
| `link-text-mismatch` | 2% (8) | 0.2% (9) | 90.2% |
| `entity-encoded-text` | 0% (0) | 0.2% (9) | too few to say |
| `fake-logo-google` | 0.3% (1) | 0.1% (6) | too few to say |
| `bec-pretext` | 0% (0) | 0.1% (6) | too few to say |
| `link-ip-host` | 0% (0) | 0.1% (6) | too few to say |
| `link-shortener` | 3.5% (14) | 0.1% (5) | 96.7% |
| `credential-request` | 0.8% (3) | 0.1% (5) | too few to say |
| `link-brand-in-domain` | 0.5% (2) | 0.1% (4) | too few to say |
| `date-future` | 0.3% (1) | 0.1% (4) | too few to say |
| `display-name-email` | 0% (0) | 0.1% (4) | too few to say |
| `fake-logo-godaddy` | 0% (0) | 0.1% (3) | too few to say |
| `hidden-text` | 65.5% (262) | 0% (2) | 99.9% |
| `money-lure` | 46.5% (186) | 0% (2) | 99.9% |
| `attachment-*` | 1% (4) | 0% (2) | too few to say |
| `mailer-script` | 0.8% (3) | 0% (2) | too few to say |
| `callback-phishing` | 0.5% (2) | 0% (2) | too few to say |
| `link-userinfo` | 2.8% (11) | 0% (1) | 99.1% |
| `link-many-subdomains` | 1% (4) | 0% (1) | too few to say |
| `random-filler` | 61.8% (247) | 0% (0) | 100% |
| `spf-fail` | 56.5% (226) | 0% (0) | 100% |
| `dkim-unaligned` | 48.3% (193) | 0% (0) | 100% |
| `rule-casino-bonus` | 34% (136) | 0% (0) | 100% |
| `spf-none` | 23.5% (94) | 0% (0) | 100% |
| `dkim-none` | 20% (80) | 0% (0) | 100% |
| `dkim-fail` | 16% (64) | 0% (0) | 100% |
| `arc-broken` | 15% (60) | 0% (0) | 100% |
| `brand-impersonation` | 7% (28) | 0% (0) | 100% |
| `bec-reply-moved` | 3.3% (13) | 0% (0) | 100% |
| `rule-survey-prize` | 3.3% (13) | 0% (0) | 100% |
| `dmarc-fail` | 3% (12) | 0% (0) | 100% |
| `link-encoded-email` | 2.5% (10) | 0% (0) | 100% |
| `disguised-from` | 2.3% (9) | 0% (0) | too few to say |
| `spf-softfail` | 1.8% (7) | 0% (0) | too few to say |
| `sender-lookalike` | 1.5% (6) | 0% (0) | too few to say |
| `parcel-fee-lure` | 1.5% (6) | 0% (0) | too few to say |
| `dkim-sha1` | 1.5% (6) | 0% (0) | too few to say |
| `disguised-subject` | 1.3% (5) | 0% (0) | too few to say |
| `image-only` | 1.3% (5) | 0% (0) | too few to say |
| `mixed-script-text` | 1% (4) | 0% (0) | too few to say |
| `invisible-splitters` | 1% (4) | 0% (0) | too few to say |
