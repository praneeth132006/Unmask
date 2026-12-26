# Unmask on the command line

The same engine as the extension, for security teams, mail pipelines and scripts. One file, no dependencies, Node 20 or newer. Everything runs locally; only `domain` makes network requests (to Google Public DNS, with the domain name only).

```bash
pnpm cli                    # builds cli/dist/unmask.mjs and runs a smoke test
node cli/dist/unmask.mjs check suspicious.eml
```

| Command | What it does |
|---|---|
| `unmask check a.eml b.eml` | Verdict, plain-language reasons and the biggest score contributions for each email |
| `unmask check reported/ --recursive` | Every `.eml` file in a folder and its sub-folders, with a one-line summary on stderr |
| `unmask check *.eml --json` | One JSON object per line (NDJSON) |
| `unmask check *.eml --format csv` | One row per email for a spreadsheet |
| `cat mail.eml \| unmask check - --fail-on suspicious` | Reads stdin; exits 1 if the email is Suspicious or worse |
| `unmask report mail.eml -f stix -o case.json` | Writes a report: `html`, `pdf`, `docx` or `stix` (STIX 2.1 bundle). `-o -` writes to stdout |
| `unmask domain example.com` | Is the domain spoofable? SPF, DMARC, DKIM, MX, MTA-STS, BIMI and the fix |

`unmask <command> --help` lists every option. Reports also take `--case`, `--analyst`, `--org`, `--notes`, `--tlp` and `--audience`, and carry the SHA-256 of the file you gave.

**Each JSON line** has `verdict` (`clear`, `suspicious`, `high`, `not-checked` or `error`), `label`, `score`, `headline`, `reasons`, `action`, `findings`, `sha256`, `unchecked` (parts that couldn't be read), `attachedEmails` and `iocs`. Indicator values are exact, **not defanged**, and each has a `role`: `malicious` is the scammer's own; `spoofed`, `shared` and `seen` belong to somebody else or aren't proven bad. Only block `malicious` ones.

| Exit code | Meaning |
|---|---|
| `0` | Every email was checked and none reached `--fail-on` |
| `1` | At least one email reached `--fail-on` |
| `2` | A mistyped option or command. Nothing was checked |
| `3` | At least one email couldn't be read or checked. The others still were |

`NO_COLOR=1` turns colours off.

### In a mail pipeline

Postfix, procmail or any filter that can pipe a message can call it:

```bash
unmask check - --json --fail-on high < "$MESSAGE" >> /var/log/unmask.ndjson
case $? in
  0) ;;
  1) echo "X-Unmask: high-risk" ;;
  *) echo "X-Unmask: not-checked" ;;
esac
```
