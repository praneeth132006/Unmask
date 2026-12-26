/**
 * unmask: Unmask's engine on the command line, for security teams and mail pipelines.
 *
 * Everything runs locally; only `domain` makes network requests (Google Public DNS).
 */
import '../../extension/src/lib/domShim';
import { createHash } from 'node:crypto';
import { readdirSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { basename, join } from 'node:path';
import { parseArgs, type ParseArgsConfig } from 'node:util';
import { analyzeRawEmail } from '../../extension/src/core/analyze';
import { plainSummary } from '../../extension/src/core/plain';
import { isNotChecked, verdictLabel } from '../../extension/src/core/facts';
import { scoreBreakdown } from '../../extension/src/core/breakdown';
import type { Report } from '../../extension/src/core/types';
import { buildReportFile, collectIocs, type Audience, type ReportFormat, type Tlp } from '../../extension/src/report';
import { cleanDomain, lookupPosture } from '../../extension/src/lib/domainPosture';

const VERSION = process.env.UNMASK_VERSION ?? '0.0.0';
const tty = process.stdout.isTTY && !process.env.NO_COLOR;
const c = (code: string) => (s: string) => (tty ? `\x1b[${code}m${s}\x1b[0m` : s);
const red = c('31;1'), yellow = c('33;1'), green = c('32;1'), dim = c('2'), bold = c('1');
const LEVELS = ['suspicious', 'high'], CHECK_FORMATS = ['text', 'ndjson', 'csv'], REPORT_FORMATS = ['html', 'pdf', 'docx', 'stix'];
const AUDIENCES = ['both', 'executive', 'technical'], TLPS = ['CLEAR', 'GREEN', 'AMBER', 'RED'];

const HELP = `unmask ${VERSION}: see what a suspicious email is really hiding

Usage:
  unmask check <file.eml | folder | -> ...   verdict and reasons for each email
  unmask report <file.eml | ->               write a report: html, pdf, docx or stix
  unmask domain <domain>                     could someone fake this domain?
  unmask <command> --help                    options for one command
  unmask --version

Exit codes: 0 fine, 1 an email reached --fail-on, 2 wrong options,
            3 at least one email couldn't be read or checked.`;

const COMMAND_HELP = {
  check: `Usage: unmask check <file.eml | folder | -> ... [options]

  --recursive, -r          look inside sub-folders too
  --format text|ndjson|csv what to print (--json means ndjson)
  --fail-on suspicious|high
                           exit 1 when an email reaches this level
  --quiet, -q              one line per email

A folder means every .eml file in it. A dash reads one email from stdin.
A one-line summary goes to stderr when there is more than one email.`,
  report: `Usage: unmask report <file.eml | -> [options]

  --format, -f html|pdf|docx|stix   (default html)
  --out, -o <path | ->              where to write it; - means stdout
  --case <id>  --analyst <name>  --org <name>  --notes <text>
  --tlp clear|green|amber|red       sharing level (default amber)
  --audience both|executive|technical`,
  domain: `Usage: unmask domain <domain> [--json]

Reads the public mail records of a domain. The name is sent to Google Public DNS.`,
};

class UsageError extends Error {}

function parse<T extends NonNullable<ParseArgsConfig['options']>>(args: string[], options: T) {
  try {
    return parseArgs({ args, options: { ...options, help: { type: 'boolean', short: 'h' } }, allowPositionals: true, strict: true });
  } catch (e) {
    throw new UsageError((e as Error).message.split('. To specify')[0]!);
  }
}
function oneOf(name: string, value: string | undefined, allowed: string[]): string | undefined {
  if (value !== undefined && !allowed.includes(value)) throw new UsageError(`${name} takes ${allowed.join(', ')}`);
  return value;
}

/** Bytes, never text: decoding here would garble every accented letter and change the signature and the hashes. */
const read = (file: string): Buffer => readFileSync(file === '-' ? 0 : file);

function* emails(paths: string[], recursive: boolean): Generator<string> {
  for (const p of paths) {
    let folder = false;
    try { folder = p !== '-' && statSync(p).isDirectory(); } catch { /* reported when it is read */ }
    if (!folder) { yield p; continue; }
    const inside = readdirSync(p, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name));
    for (const f of inside) {
      if (f.isFile() && /\.eml$/i.test(f.name)) yield join(p, f.name);
      else if (f.isDirectory() && recursive) yield* emails([join(p, f.name)], true);
    }
  }
}

// A leading =, +, - or @ would run as a formula when the sheet is opened, and this text comes from scammers.
const cell = (v: unknown) => { const s = String(v ?? '').replace(/\r?\n/g, ' '); return `"${(/^[=+\-@\t]/.test(s) ? `'${s}` : s).replace(/"/g, '""')}"`; };
const sha256 = (b: Buffer) => createHash('sha256').update(b).digest('hex');

const record = (file: string, raw: Buffer, r: Report) => {
  const s = plainSummary(r);
  return {
    file, sha256: sha256(raw), verdict: isNotChecked(r) ? 'not-checked' : r.verdict, label: verdictLabel(r), score: r.score,
    subject: r.email.subject, from: r.email.from?.address ?? null, headline: s.headline, reasons: s.reasons, action: s.action,
    notChecked: r.notChecked ?? null, unchecked: r.unchecked ?? [],
    findings: r.findings.map(({ id, severity, points, title, detail }) => ({ id, severity, points, title, detail })),
    iocs: collectIocs(r),
    attachedEmails: (r.attachedEmails ?? []).map((a) => ({ filename: a.filename, verdict: a.report.verdict, score: a.report.score, from: a.report.email.from?.address ?? null, subject: a.report.email.subject })),
  };
};

async function check(args: string[]): Promise<number> {
  const { values: v, positionals } = parse(args, { json: { type: 'boolean' }, format: { type: 'string' }, 'fail-on': { type: 'string' }, quiet: { type: 'boolean', short: 'q' }, recursive: { type: 'boolean', short: 'r' } });
  if (v.help) { console.log(COMMAND_HELP.check); return 0; }
  if (!positionals.length) throw new UsageError('check needs a file, a folder, or - for stdin');
  const format = v.json ? 'ndjson' : oneOf('--format', v.format, CHECK_FORMATS) ?? 'text';
  const failOn = oneOf('--fail-on', v['fail-on'], LEVELS);
  const count = { clear: 0, suspicious: 0, high: 0, failed: 0 };
  if (format === 'csv') console.log('file,verdict,score,from,subject,headline,sha256,error');
  for (const file of emails(positionals, !!v.recursive)) {
    let raw: Buffer, r: Report;
    try {
      raw = read(file);
      r = await analyzeRawEmail(raw);
    } catch (e) {
      // One bad file must not hide the answer for the others.
      count.failed++;
      const error = e instanceof Error ? e.message : String(e);
      if (format === 'ndjson') console.log(JSON.stringify({ file, verdict: 'error', error }));
      else if (format === 'csv') console.log([file, 'error', '', '', '', '', '', error].map(cell).join(','));
      else console.error(`unmask: ${file}: ${error}`);
      continue;
    }
    if (isNotChecked(r)) count.failed++;
    else count[r.verdict]++;
    const rec = record(file, raw, r);
    if (format === 'ndjson') { console.log(JSON.stringify(rec)); continue; }
    if (format === 'csv') { console.log([file, rec.verdict, rec.score, rec.from, rec.subject, rec.headline, rec.sha256, ''].map(cell).join(',')); continue; }
    const color = isNotChecked(r) ? dim : r.verdict === 'high' ? red : r.verdict === 'suspicious' ? yellow : green;
    console.log(`${color(isNotChecked(r) ? rec.label : `${rec.label} · ${r.score}/100`)}  ${dim(file === '-' ? 'stdin' : basename(file))}`);
    if (v.quiet) continue;
    console.log(`  ${bold(r.email.subject || '(no subject)')}  ${dim(r.email.from?.address ?? '')}`);
    console.log(`  ${rec.headline}`);
    for (const reason of rec.reasons) console.log(`   • ${reason}`);
    const b = scoreBreakdown(r);
    if (b.raised.length) console.log(dim(`  ${b.raised.slice(0, 6).map((p) => `+${p.points} ${p.title}`).join('\n  ')}`));
    for (const u of rec.unchecked) console.log(yellow(`  Not checked: ${u}`));
    console.log(`  ${rec.action}\n`);
  }
  const total = count.clear + count.suspicious + count.high + count.failed;
  if (!total) throw new UsageError('no .eml files found');
  if (total > 1) console.error(`${total} emails: ${count.high} high risk, ${count.suspicious} suspicious, ${count.clear} with no red flags, ${count.failed} not checked`);
  if (failOn && (count.high || (failOn === 'suspicious' && count.suspicious))) return 1;
  return count.failed ? 3 : 0;
}

async function report(args: string[]): Promise<number> {
  const str = { type: 'string' } as const;
  const { values: v, positionals } = parse(args, { format: { ...str, short: 'f' }, out: { ...str, short: 'o' }, case: str, analyst: str, org: str, notes: str, tlp: str, audience: str });
  if (v.help) { console.log(COMMAND_HELP.report); return 0; }
  const file = positionals[0];
  if (!file) throw new UsageError('report needs a file');
  if (positionals.length > 1) throw new UsageError('report takes one file at a time');
  const format = (oneOf('--format', v.format, REPORT_FORMATS) ?? 'html') as ReportFormat;
  const tlp = oneOf('--tlp', v.tlp?.toUpperCase(), TLPS) as Tlp | undefined;
  const audience = oneOf('--audience', v.audience, AUDIENCES) as Audience | undefined;
  const raw = read(file);
  const r = await analyzeRawEmail(raw);
  const out = await buildReportFile(r, format, {
    version: VERSION, audience, evidence: { emlSha256: sha256(raw), emlSize: raw.length },
    meta: { caseId: v.case, preparedBy: v.analyst, organisation: v.org, notes: v.notes, tlp },
  });
  const data = typeof out.data === 'string' ? out.data : new Uint8Array(await new Blob([out.data]).arrayBuffer());
  const path = v.out ?? `${file === '-' ? 'unmask-report' : basename(file).replace(/\.[^.]+$/, '')}.${out.ext}`;
  if (path === '-') { await new Promise((done) => process.stdout.write(data, done)); return 0; }
  writeFileSync(path, data);
  console.error(`wrote ${path}`);
  return isNotChecked(r) ? 3 : 0;
}

async function domain(args: string[]): Promise<number> {
  const { values: v, positionals } = parse(args, { json: { type: 'boolean' } });
  if (v.help) { console.log(COMMAND_HELP.domain); return 0; }
  const d = cleanDomain(positionals[0] ?? '');
  if (!d) throw new UsageError('domain needs a domain, e.g. example.com');
  const p = await lookupPosture(d);
  if (v.json) { console.log(JSON.stringify(p)); return 0; }
  const color = p.grade === 'protected' ? green : p.grade === 'partial' ? yellow : red;
  console.log(color(p.headline));
  for (const ch of p.checks) {
    const mark = ch.status === 'good' ? green('✓') : ch.status === 'bad' ? red('✕') : ch.status === 'warn' ? yellow('!') : dim('i');
    console.log(` ${mark} ${bold(ch.label)}  ${ch.says}`);
    if (ch.fix) console.log(dim(`     Fix: ${ch.fix}`));
  }
  return 0;
}

async function main(argv: string[]): Promise<number> {
  const [cmd, ...rest] = argv;
  if (!cmd || cmd === '-h' || cmd === '--help' || cmd === 'help') { console.log(HELP); return cmd ? 0 : 2; }
  if (cmd === '-v' || cmd === '--version') { console.log(VERSION); return 0; }
  if (cmd === 'check') return check(rest);
  if (cmd === 'report') return report(rest);
  if (cmd === 'domain') return domain(rest);
  throw new UsageError(`unknown command "${cmd}"`);
}

// `unmask check mail.eml | head` closes our output early; that isn't an error.
process.stdout.on('error', (e: NodeJS.ErrnoException) => { if (e.code === 'EPIPE') process.exit(0); throw e; });

main(process.argv.slice(2)).then(
  (code) => { process.exitCode = code; },
  (e: unknown) => {
    const usage = e instanceof UsageError;
    console.error(`unmask: ${e instanceof Error ? e.message : String(e)}${usage ? '\nTry: unmask --help' : ''}`);
    process.exitCode = usage ? 2 : 3;
  },
);
