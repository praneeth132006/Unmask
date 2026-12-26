# Unmask for teams, schools and families

Unmask is free for organisations too. There is no paid tier, no account and no sign-up. Everything below uses tools you already have.

<img src="images/teams/teams-flow.svg" alt="How Unmask works in a team: 1. the IT admin installs Unmask and pastes the protection list once, in Google Admin, Intune, Group Policy or a Mac profile. 2. Every work browser gets Unmask and the list, shown as From your organisation. 3. When a fake arrives, for example the CEO's name from a Gmail address, Unmask shows a red warning. 4. The employee reports it, and it lands in the admin's own security dashboard. Nothing goes to Unmask's developer." width="960">

**Pick your path:**

| You are | Time | Go to |
|---|---|---|
| A family, or a small team with no IT admin | 10 minutes | [Path A: share a file](#path-a-share-the-list-as-a-file) |
| An IT admin (Google Workspace, Microsoft 365, Windows domain, Macs) | 30 minutes | [Path B: install it for everyone](#path-b-install-it-for-everyone) |

## Where is the dashboard?

**Unmask has no dashboard of its own, on purpose.** It never collects anything, so there is nothing to show on a website of ours. Everything a team needs lives in places you already have:

| You want to… | Where |
|---|---|
| Install Unmask on every computer, and set the list | **Google Admin:** [admin.google.com](https://admin.google.com) → Devices → Chrome → Apps & extensions<br>**Microsoft Intune:** [intune.microsoft.com](https://intune.microsoft.com) → Devices → Configuration<br>**Windows domain:** Group Policy Management Editor<br>**Macs:** your MDM (Jamf, Kandji, Mosyle…) |
| See which computers have it | **Google Admin:** Devices → Chrome → Reports → *Apps & extensions usage*<br>**Microsoft:** the Edge or Chrome policy report in Intune |
| See the emails people reported | **Google Workspace:** Admin console → Security → *Alert center* ("User reported phishing")<br>**Microsoft 365:** [security.microsoft.com](https://security.microsoft.com) → Submissions → *User reported* |
| Change the list for everyone | Same place you set it. Browsers pick up the change by themselves. |
| See what a single person sees | On their computer: Unmask → **Settings** → *People and companies I trust* |

## Path A: share the list as a file

For families and small teams. One person sets up the list, everyone else imports it.

### Step 1. Fill in the protection list

Open Unmask, click **Settings**, and open **People and companies I trust**:

- **Companies you use:** the name and real domain of your bank, phone company, payroll provider. *Example:* HDFC Bank → `hdfcbank.com, hdfcbank.net`.
- **People who might be impersonated:** your boss, accountant or a parent, with every address they really use.
- **Trusted senders:** addresses or whole domains you trust.

<img src="images/teams/teams-own-list.png" alt="The protection list with a company (Airtel, airtel.in), a person (Amma, lakshmi.r@gmail.com) and a trusted domain (school.edu.in)" width="376">

### Step 2. Trust the people you hear from, in one click

Under **Trusted senders**, Unmask suggests people who email you often and whose emails were signed by their own domain, so the address is really theirs. Click **Trust** on each, or **Trust all**.

<img src="images/teams/teams-suggestions.png" alt="Suggested from your inbox: HDFC Bank, GitHub and Ravi Kumar, each with a Trust button, and a Trust all 3 button" width="376">

Senders that weren't signed, or that you've only heard from once or twice, are never suggested.

### Step 3. Export the list

Click **Export list**. Unmask saves `unmask-protection.json` to your Downloads folder.

<img src="images/teams/teams-share.png" alt="Share with family or your team: Export list and Import list buttons" width="376">

### Step 4. Import it on every other computer

Send the file to your family or team (WhatsApp, email, a shared drive). On each computer: Unmask → **Settings** → **Import list** → pick the file.

Importing only **adds** entries. It never deletes anything that person already had.

### Step 5. Keep it up to date

When something changes (a new bank, a new manager), update the list on your computer, export again, and send the new file. Importing it again adds the new entries.

## Path B: install it for everyone

For IT admins. Unmask installs by itself on every work browser, and the list appears for everyone without them doing anything.

**Extension IDs you'll need**
- Chrome and Edge (from the Chrome Web Store): `bcogajaabcenbcbfbcgfjmccjdlfklcc`
- Firefox: `unmask@praneeth132006.github.io`

### Step 1. Build the list

The easiest way: install Unmask on your own computer, fill in the protection list as in [Path A, steps 1 and 2](#step-1-fill-in-the-protection-list), then open **For IT admins: save as a policy** and pick your console: Google Admin, Windows registry, Intune, Mac or Firefox. You get a ready-made file.

Examples of each file are in [docs/templates](https://github.com/praneeth132006/Unmask/tree/main/docs/templates). Every one is read back by an automatic test, so the format is right; they haven't been run in each vendor's console.

To write it by hand instead, it looks like this:

```json
{
  "label": "Acme IT",
  "brands": [
    { "name": "Acme Payroll", "domains": ["acmepayroll.com"] },
    { "name": "HDFC Bank", "domains": ["hdfcbank.com", "hdfcbank.net"] }
  ],
  "contacts": [
    { "name": "Priya Menon", "addresses": ["priya@acme.com"] }
  ],
  "trusted": ["acme.com"]
}
```

- `label` is shown to employees as "From “Acme IT”".
- **brands:** companies whose real domains you know. Anything else claiming to be them gets a red warning.
- **contacts:** people scammers impersonate, with every address they really use. The CEO, finance, HR.
- **trusted:** your own domain and close vendors.

Invalid entries (a company with no domain, a malformed address) are skipped, and Unmask's Settings say which and why. The limits are 500 companies, 500 people and 500 trusted senders.

### Step 2. Install it and push the list

Do the part for your console.

<details open>
<summary><b>Google Admin console</b> (Google Workspace, Chrome Enterprise)</summary>

1. Sign in at [admin.google.com](https://admin.google.com).
2. Go to **Devices → Chrome → Apps & extensions → Users & browsers**.
3. On the left, pick the organisational unit (for example, the whole company).
4. Click the yellow **+** at the bottom right → **Add Chrome app or extension by ID**, paste `bcogajaabcenbcbfbcgfjmccjdlfklcc`, and choose **From the Chrome Web Store**.
5. Set **Installation policy** to **Force install + pin to browser toolbar**.
6. In **Policy for extensions** on the right, paste the contents of `google-admin.json`. It looks like this:

   ```json
   { "protectionList": { "Value": { "label": "Acme IT", "brands": [], "contacts": [], "trusted": ["acme.com"] } } }
   ```

7. Click **Save**. Browsers pick it up within a few hours, or straight away after a restart.

</details>

<details>
<summary><b>Windows: Group Policy</b> (Chrome or Edge)</summary>

1. Install the Chrome or Edge administrative templates if you haven't already.
2. In the Group Policy Management Editor, open **Extensions → Configure the list of force-installed apps and extensions** and add:

   ```
   bcogajaabcenbcbfbcgfjmccjdlfklcc;https://clients2.google.com/service/update2/crx
   ```

3. Push the list as a registry value. Type `REG_SZ`, name `protectionList`, data: the list JSON from step 1 on **one line**.
   - Chrome: `HKLM\Software\Policies\Google\Chrome\3rdparty\extensions\bcogajaabcenbcbfbcgfjmccjdlfklcc\policy`
   - Edge: `HKLM\Software\Policies\Microsoft\Edge\3rdparty\extensions\bcogajaabcenbcbfbcgfjmccjdlfklcc\policy`

   Group Policy Preferences → **Registry** is the easiest way to push it to every computer.

</details>

<details>
<summary><b>Microsoft Intune</b> (Edge or Chrome)</summary>

1. At [intune.microsoft.com](https://intune.microsoft.com), go to **Devices → Configuration → Create → New policy**, platform **Windows 10 and later**, profile **Settings catalog**.
2. Add **Microsoft Edge → Extensions → Control which extensions are installed silently** (or the Chrome equivalent), with `bcogajaabcenbcbfbcgfjmccjdlfklcc;https://clients2.google.com/service/update2/crx`.
3. Push the list as the same registry value as in the Group Policy section, using a PowerShell script or a custom OMA-URI.
4. Assign the policy to your users or devices.

</details>

<details>
<summary><b>Macs</b> (configuration profile from your MDM)</summary>

1. Force-install with the Chrome policy `ExtensionInstallForcelist` (same value as Windows).
2. Add a custom payload with the domain `com.google.Chrome.extensions.bcogajaabcenbcbfbcgfjmccjdlfklcc` and a key `protectionList` holding the list as a **dictionary** (not a string).

</details>

<details>
<summary><b>Firefox</b> (policies.json)</summary>

Put this in Firefox's `policies.json` (or the matching Group Policy):

```json
{
  "policies": {
    "ExtensionSettings": {
      "unmask@praneeth132006.github.io": {
        "installation_mode": "force_installed",
        "install_url": "https://addons.mozilla.org/firefox/downloads/latest/unmask-phishing-inspector/latest.xpi"
      }
    },
    "3rdparty": {
      "Extensions": {
        "unmask@praneeth132006.github.io": {
          "protectionList": { "label": "Acme IT", "brands": [], "contacts": [], "trusted": ["acme.com"] }
        }
      }
    }
  }
}
```

</details>

### Step 3. Check that it worked

On any work computer:

1. Open `chrome://policy` (or `edge://policy`) and click **Reload policies**. Unmask's ID appears with a `protectionList` policy.
2. Open Unmask → **Settings**. The list starts with **From “Acme IT”** and your entries:

<img src="images/teams/teams-org-list.png" alt="From “Acme IT”: set by your IT administrator for everyone. Acme Payroll, HDFC Bank, Priya Menon (CEO) and trusted acme.com" width="376">

Employees can't change or remove these entries. They can still add their own below them, but an entry with the same name as one of yours isn't used: only the addresses you gave count.

### Step 4. What employees see

Nothing to learn. When an email imitates anyone on the list, a warning appears inside Gmail or Outlook:

<img src="images/inbox/gmail-banner.png" alt="A red Unmask banner inside Gmail: High risk, this email looks like a scam" width="720">

When they click a risky link, Unmask stops it first:

<img src="images/inbox/gmail-link-warning.png" alt="Unmask stops a click: Wait, this link goes to paypa1-secure.top, with Go back and Open anyway" width="720">

**Tip for your announcement email:** "We've installed Unmask. If you see a red warning, don't click, don't reply. Use Report phishing."

### Step 5. Reports come to you

- **Gmail:** employees click **Report phishing in Gmail** in Unmask (it opens Gmail's own report). In Google Workspace, reports show up in **Admin console → Security → Alert center** as "User reported phishing".
- **Outlook:** employees use Outlook's own **Report** button. Reports show up at [security.microsoft.com](https://security.microsoft.com) → **Submissions → User reported**.

Unmask is not in the middle: reports go from your mail system to your admin console.

### Step 6. Update the list

Edit the policy in the same place and save. Browsers pick up the change by themselves, usually within a few hours.

## Fix settings for everyone

These policies go in the same place as `protectionList`. All are optional.

| Policy | What it does |
|---|---|
| `settings` | `true` or `false` for any of `gmailBanner`, `clickProtection`, `inboxBadges`, `peekButtons`, `scanInbox`, `loginGuard`, `senderHistory`, `scamRadar`, `autoDomainAge`, `domainIntel`, `ipIntel`, `simpleMode`, `largeText`, `onDeviceAi`. Employees see "Set by your organisation" and can't change it. `loginGuard` also needs the browser permission to read all sites. |
| `hidePublicReports` | `true` hides the buttons that report to GitHub, APWG, Netcraft, PhishTank and Google. |
| `disabledServices` | Hides lookup buttons. Any of `virustotal`, `urlscan`, `hybrid`, `abusech`, `phishtank`, `trace`. |
| `helpText`, `helpUrl` | A line on every warning, and a **Get help** link: "Forward it to security@acme.com". |
| `skipWelcome` | `true` stops the one-time welcome tab. |

**Send nothing outside at all:**

```json
{
  "settings": { "scamRadar": false, "autoDomainAge": false, "domainIntel": false, "ipIntel": false },
  "hidePublicReports": true,
  "disabledServices": ["virustotal", "urlscan", "hybrid", "abusech", "phishtank", "trace"]
}
```

The [data protection sheet](TRUST.md) lists every outside request and what is stored.

## Phones and desktop apps

Browser extensions only run in browsers. For the rest there are two add-ins, both **previews**: they are built and tested automatically, but not yet published or tried in many real accounts.

- **Outlook on Windows, Mac, iPhone and Android:** Microsoft 365 admin center → **Settings → Integrated apps → Upload custom apps**, and give the address `https://praneeth132006.github.io/Unmask/outlook/manifest.xml`. Assign it to a test group first. It can take a day to appear. See the [Outlook add-in guide](OUTLOOK_ADDIN.md).
- **Gmail apps on Android and iPhone:** publish the add-on privately inside your own Google Workspace domain. See the [Gmail add-on guide](GMAIL_ADDON.md).

**Your protection list doesn't reach these two add-ins yet.** They do every other check.

## Try it first, and how to undo it

1. **Pilot:** install it for about ten people from different teams for two weeks. Ask them to note every wrong warning.
2. **Tune:** add the senders that caused wrong warnings to `trusted`, or [report them](https://github.com/praneeth132006/Unmask/issues/new/choose).
3. **Roll out** one organisational unit at a time.
4. **Stop at once:** remove Unmask from the force-install list, or set its `installation_mode` to `blocked`. Browsers remove it at their next policy update, and everything it stored goes with it.
5. **Stay on one version:** host a signed package from the [releases page](https://github.com/praneeth132006/Unmask/releases) yourself and point the force-install list at it.

**For your help desk:** a red banner means don't click, don't reply, report it. Unmask never deletes or blocks an email. "Not checked" means just that, not "safe".

## Paying suppliers safely

Fake invoices and "our bank details have changed" emails can come from a supplier's real, hacked mailbox. Then every sender check passes. **"Nothing looks wrong" never confirms a bank account.** Use these rules for every payment:

1. **New or changed bank details: call first.** Use the number on an old paid invoice or your contract, never one from the email.
2. **Two people** approve new payees and any payment above an amount you choose.
3. **Read the account name back** from your bank's payee check. If it doesn't match, stop.
4. **No rush, no secrets.** Urgency or "don't tell anyone" is a reason to wait.
5. Add your suppliers under **Protection list → Add many suppliers from a spreadsheet**, so Unmask warns when somebody imitates them.

Paid already? Call your bank at once: the first hours matter most.

## Turn off the welcome tab

Unmask opens a one-time welcome tab on install. To stop that on managed browsers, set the policy `skipWelcome` to `true` next to `protectionList`, in the same place (Google Admin's *Policy for extensions* box, the registry, Intune, a Mac profile or Firefox's `policies.json`).

## Online checks at work

Every check that runs on the computer needs no key and no account: sender, links, look-alike domains, attachments, QR codes, tracking pixels, the protection list. That's most of Unmask, and it's free for any use, including in companies.

The optional buttons for outside services follow those services' own rules:

- **VirusTotal's free API is for personal use only.** In a business it needs a VirusTotal Premium licence. Without one, leave the VirusTotal key empty on work computers. Unmask works fine without it.
- **urlscan.io, Hybrid Analysis and abuse.ch** each have their own terms for organisations. Check them before rolling keys out.

See [Limits & costs](LIMITS_AND_COSTS.md) for each service.

## Questions

**Does Unmask send us, or anyone, our employees' emails?** No. Emails are analysed on each computer. The admin pushes the list *to* browsers; nothing comes back. See the [privacy policy](../PRIVACY.md).

**Does it cost anything for a company?** No. Unmask is free and MIT-licensed for everyone.

**Can employees turn it off?** If you force-install it, they can't remove it. They can change their own settings, except those you [fix by policy](#fix-settings-for-everyone).

**Does it work in Outlook?** Yes, in Outlook on the web (outlook.office.com and outlook.live.com). The desktop and phone apps need the [preview add-in](#phones-and-desktop-apps). In a shared or delegated mailbox open in the browser, Unmask works as in your own.

**Something's wrong, or a real email got a warning?** [Open an issue](https://github.com/praneeth132006/Unmask/issues/new/choose). There's a template for wrong verdicts.
