/**
 * The public benchmark: how much real phishing Unmask catches, and how often
 * it raises a false alarm on real legitimate email. Skipped unless the
 * corpora were downloaded (node scripts/benchmark/fetch.mjs), so ordinary
 * test runs are unaffected. CI runs it on every push to main.
 *
 *   UNMASK_BENCH_DIR=.cache/benchmark UNMASK_BENCH_OUT=.cache/benchmark/result \
 *     pnpm --filter unmask-extension exec vitest run tests/benchmark.test.ts
 *
 * A false alarm is a legitimate email rated Suspicious or High risk.
 * UNMASK_BENCH_MAX_FALSE_ALARM_PCT and UNMASK_BENCH_MIN_CAUGHT_PCT turn the
 * numbers into a pass/fail gate.
 */
import { existsSync, mkdirSync, readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { analyzeRawEmail } from '../src/core/analyze';

const dir = process.env.UNMASK_BENCH_DIR ? resolve(__dirname, '..', '..', process.env.UNMASK_BENCH_DIR) : '';
const enabled = !!dir && existsSync(join(dir, 'phish')) && existsSync(join(dir, 'ham'));

interface Row { file: string; verdict: string; score: number; ms: number; top: string[]; checks: string[]; subject: string }

async function run(sub: 'phish' | 'unseen' | 'ham'): Promise<Row[]> {
  const files = readdirSync(join(dir, sub)).filter((f) => f.endsWith('.eml')).sort((a, b) => a.localeCompare(b, undefined, { numeric: true }));
  const rows: Row[] = [];
  for (const f of files) {
    const t0 = performance.now();
    try {
      const r = await analyzeRawEmail(readFileSync(join(dir, sub, f)));
      rows.push({ file: f, verdict: r.verdict, score: r.score, ms: performance.now() - t0, top: r.findings.filter((x) => x.points > 0).slice(0, 4).map((x) => checkId(x.id)), checks: [...new Set(r.findings.filter((x) => x.points > 0).map((x) => checkId(x.id)))], subject: r.email.subject.slice(0, 90) });
    } catch (e) {
      rows.push({ file: f, verdict: 'error', score: 0, ms: performance.now() - t0, top: [String(e).slice(0, 120)], checks: [], subject: '' });
    }
  }
  return rows;
}

/** Finding ids carry a per-item suffix (link-3, vt-<hash>); the check is the part before it. */
const checkId = (id: string) => id.replace(/[0-9a-f]{12}$/, '*').replace(/[-:]\d+$/, '');

export interface CheckPrecision { id: string; phish: number; ham: number; phishPct: number; hamPct: number; precision: number }

/**
 * How well each check separates phishing from real mail. Precision is
 * weighted for the corpora's different sizes: the chance a firing is on
 * phishing if the two kinds of mail were equally common.
 */
function perCheck(phish: Row[], ham: Row[]): CheckPrecision[] {
  const count = (rows: Row[]) => { const n: Record<string, number> = {}; for (const r of rows) for (const c of r.checks) n[c] = (n[c] ?? 0) + 1; return n; };
  const p = count(phish), h = count(ham);
  return [...new Set([...Object.keys(p), ...Object.keys(h)])].map((id) => {
    const phishRate = (p[id] ?? 0) / Math.max(1, phish.length), hamRate = (h[id] ?? 0) / Math.max(1, ham.length);
    return { id, phish: p[id] ?? 0, ham: h[id] ?? 0, phishPct: pct(p[id] ?? 0, phish.length), hamPct: pct(h[id] ?? 0, ham.length), precision: phishRate + hamRate ? Math.round((phishRate / (phishRate + hamRate)) * 1000) / 10 : 0 };
  }).filter((c) => c.phish + c.ham >= 3).sort((a, b) => b.ham - a.ham || b.phish - a.phish);
}

const pct = (n: number, d: number) => (d ? Math.round((n / d) * 1000) / 10 : 0);
/** 95% range a rate could plausibly have, given how many emails were measured (Wilson). */
export function range(n: number, d: number): [number, number] {
  if (!d) return [0, 0];
  const z = 1.96, p = n / d, k = 1 + (z * z) / d;
  const mid = (p + (z * z) / (2 * d)) / k, half = (z / k) * Math.sqrt((p * (1 - p)) / d + (z * z) / (4 * d * d));
  return [Math.round((mid - half) * 1000) / 10, Math.round((mid + half) * 1000) / 10];
}
const between = ([a, b]: [number, number]) => `${a} to ${b}%`;

/** The near-identical copies of one mass mailing count once: same subject shape, same checks. */
const campaign = (r: Row) => `${r.subject.toLowerCase().replace(/[^\p{L}]+/gu, ' ').trim().slice(0, 40)}|${r.checks.filter((c) => !c.startsWith('link-')).sort().join(',')}`;

const flagged = (r: Row) => r.verdict === 'high' || r.verdict === 'suspicious';
function signals(rows: Row[]): [string, number][] {
  const n: Record<string, number> = {};
  for (const r of rows) for (const s of r.top) n[s] = (n[s] ?? 0) + 1;
  return Object.entries(n).sort((a, b) => b[1] - a[1]).slice(0, 12);
}

describe.skipIf(!enabled)('public benchmark', () => {
  it('measures detection and false alarms', async () => {
    const phish = await run('phish');
    const ham = await run('ham');
    const unseen = existsSync(join(dir, 'unseen')) ? await run('unseen') : [];
    const all = [...phish, ...unseen, ...ham].map((r) => r.ms).sort((a, b) => a - b);
    const falseAlarms = ham.filter(flagged);
    const summary = {
      phish: { total: phish.length, caught: phish.filter(flagged).length, high: phish.filter((r) => r.verdict === 'high').length, caughtPct: pct(phish.filter(flagged).length, phish.length) },
      ham: { total: ham.length, falseAlarms: falseAlarms.length, highRisk: ham.filter((r) => r.verdict === 'high').length, falseAlarmPct: pct(falseAlarms.length, ham.length) },
      unseen: { total: unseen.length, caught: unseen.filter(flagged).length, high: unseen.filter((r) => r.verdict === 'high').length, caughtPct: pct(unseen.filter(flagged).length, unseen.length) },
      errors: [...phish, ...unseen, ...ham].filter((r) => r.verdict === 'error').length,
      medianMs: Math.round(all[Math.floor(all.length / 2)]! * 10) / 10,
      slowestMs: Math.round(all[all.length - 1]!),
      corpus: existsSync(join(dir, 'corpus.sha256')) ? readFileSync(join(dir, 'corpus.sha256'), 'utf8').trim() : '',
      source: existsSync(join(dir, 'phish-source.txt')) ? readFileSync(join(dir, 'phish-source.txt'), 'utf8').trim() : '',
    };
    const checks = perCheck(phish, ham);
    const result = { summary, checks, missedUnseen: unseen.filter((r) => !flagged(r)).length, phishSignals: signals(phish.filter(flagged)), falseAlarmSignals: signals(falseAlarms), falseAlarms: falseAlarms.map(({ file, verdict, score, top, subject }) => ({ file, verdict, score, top, subject })), missed: phish.filter((r) => r.verdict === 'clear').map(({ file, score, subject }) => ({ file, score, subject })) };
    const kinds = (rows: Row[]) => { const g = new Map<string, boolean>(); for (const r of rows) g.set(campaign(r), (g.get(campaign(r)) ?? true) && flagged(r)); return { total: g.size, caught: [...g.values()].filter(Boolean).length }; };
    const n = (x: number) => x.toLocaleString('en-US');
    const phishRow = (label: string, t: typeof summary.phish) => `| ${label} | ${n(t.total)} | **${t.caughtPct}% caught** (${t.caught}; likely ${between(range(t.caught, t.total))}): ${t.high} High risk, ${t.caught - t.high} Suspicious |`;
    const md = [
      '| | Emails | Result |',
      '|---|---|---|',
      ...(unseen.length ? [phishRow('Phishing Unmask was never tuned on ([phishing_pot](https://github.com/rf-peixoto/phishing_pot))', summary.unseen)] : []),
      phishRow('Phishing used while improving the checks (same collection)', summary.phish),
      `| Real legitimate email from 2002 ([SpamAssassin public corpus](https://spamassassin.apache.org/old/publiccorpus/)) | ${n(ham.length)} | **${summary.ham.falseAlarmPct}% false alarms** (${falseAlarms.length}; likely ${between(range(falseAlarms.length, ham.length))}): ${summary.ham.highRisk} High risk, ${falseAlarms.length - summary.ham.highRisk} Suspicious |`,
      `| Speed | ${n(all.length)} | median ${summary.medianMs} ms per email, slowest ${summary.slowestMs} ms, ${summary.errors} errors |`,
    ].join('\n');
    // Per folder: hard_ham is marketing that looks like spam, so one average hides a lot.
    const folders = [...new Set(ham.map((r) => r.file.replace(/-[^-]*$/, '')))].sort();
    const foldersMd = ['| Legitimate folder | Emails | Suspicious | High risk |', '|---|---|---|---|', ...folders.map((f) => {
      const rows = ham.filter((r) => r.file.replace(/-[^-]*$/, '') === f), high = rows.filter((r) => r.verdict === 'high').length, sus = rows.filter((r) => r.verdict === 'suspicious').length;
      return `| \`${f}\` | ${n(rows.length)} | ${pct(sus, rows.length)}% (${sus}) | ${pct(high, rows.length)}% (${high}) |`;
    })].join('\n');
    const best = unseen.length ? summary.unseen : summary.phish;
    const [tpHigh, fpHigh] = [best.high / best.total, summary.ham.highRisk / ham.length], [tpAny, fpAny] = [best.caught / best.total, falseAlarms.length / ham.length];
    const right = (base: number, tp: number, fp: number) => `${Math.round((base * tp * 100) / (base * tp + (1 - base) * fp || 1))}%`;
    const ratesMd = ['| If this share of your mail is phishing | A High risk mark is right | Any warning is right |', '|---|---|---|', ...[0.5, 0.05, 0.01, 0.001].map((b) => `| ${b * 100}% | ${right(b, tpHigh, fpHigh)} | ${right(b, tpAny, fpAny)} |`)].join('\n');
    const k = kinds(unseen.length ? unseen : phish);
    const campaignsMd = `Counting near-identical emails of one mass mailing once: ${k.caught} of ${k.total} campaigns caught in full (${pct(k.caught, k.total)}%).`;
    const checksMd = ['| Check | Fires on phishing | Fires on real mail | Precision |', '|---|---|---|---|', ...checks.map((c) => `| \`${c.id}\` | ${c.phishPct}% (${c.phish}) | ${c.hamPct}% (${c.ham}) | ${c.ham + c.phish < 10 ? 'too few to say' : `${c.precision}%`} |`)].join('\n');
    if (process.env.UNMASK_BENCH_OUT) {
      const out = resolve(__dirname, '..', '..', process.env.UNMASK_BENCH_OUT);
      mkdirSync(out, { recursive: true });
      writeFileSync(join(out, 'benchmark.json'), JSON.stringify(result, null, 2));
      writeFileSync(join(out, 'benchmark.md'), `${md}\n\n${campaignsMd}\n\n${foldersMd}\n\n${ratesMd}\n`);
      writeFileSync(join(out, 'checks.md'), `${checksMd}\n`);
    }
    process.stdout.write(`\nBENCHMARK ${JSON.stringify(summary)}\n${md}\n`);
    expect(summary.errors).toBe(0);
    const maxFp = Number(process.env.UNMASK_BENCH_MAX_FALSE_ALARM_PCT ?? 100);
    const minCaught = Number(process.env.UNMASK_BENCH_MIN_CAUGHT_PCT ?? 0);
    expect(summary.ham.falseAlarmPct, `false alarms ${summary.ham.falseAlarmPct}% > ${maxFp}%`).toBeLessThanOrEqual(maxFp);
    expect(summary.phish.caughtPct, `caught ${summary.phish.caughtPct}% < ${minCaught}%`).toBeGreaterThanOrEqual(minCaught);
  }, 1_800_000);
});
