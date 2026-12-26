import { useEffect, useMemo, useRef, useState } from 'react';
import { analyzeRawEmail } from '../core/analyze';
import type { Report } from '../core/types';
import { PRACTICE, type PracticeItem } from '../demo/practice';
import { PlainCard } from './components/Overview';
import { Button, Card } from './components/ui';
import { recordStat } from '../lib/statsStore';

const ROUND = 10;

/** A shuffled round. How many are scams varies, so neither counting nor always saying "scam" wins. */
export function pickRound(items: PracticeItem[], n = ROUND, rand = Math.random, seen: readonly string[] = []): PracticeItem[] {
  // Unseen emails first, in a random order.
  const shuffle = (a: PracticeItem[]) => a.map((x) => [rand() + (seen.includes(x.id) ? 1 : 0), x] as const).sort((p, q) => p[0] - q[0]).map(([, x]) => x);
  const scams = shuffle(items.filter((i) => i.scam));
  const real = shuffle(items.filter((i) => !i.scam));
  const nScam = Math.max(n - real.length, Math.min(scams.length, Math.round(n * (0.4 + rand() * 0.3))));
  const round = [...scams.slice(0, nScam), ...real.slice(0, n - nScam)];
  return round.map((x) => [rand(), x] as const).sort((p, q) => p[0] - q[0]).map(([, x]) => x);
}

/** The same code gives everyone in a class the same emails in the same order. */
export function seeded(code: string): () => number {
  let x = 7;
  for (const c of code.trim().toLowerCase()) x = (Math.imul(x, 31) + c.codePointAt(0)!) >>> 0;
  x = (x % 2147483646) + 1;
  return () => ((x = (x * 16807) % 2147483647) / 2147483647);
}

export interface Answer { id: string; subject: string; scam: boolean; said: boolean }

/** A spreadsheet runs a cell that starts with = + - or @, so those get a quote in front. */
export const answersCsv = (answers: Answer[]) =>
  ['subject,answer,you said,correct', ...answers.map((a) => [a.subject, a.scam ? 'scam' : 'real', a.said ? 'scam' : 'real', a.scam === a.said ? 'yes' : 'no'].map((v) => `"${v.replace(/^[=+\-@]/, "'$&").replace(/"/g, '""')}"`).join(','))].join('\r\n');

const SAVED = 'unmask-practice';
interface Saved { ids: string[]; answers: Answer[]; seen: string[] }
function loadSaved(): Saved | null {
  try {
    const v = JSON.parse(sessionStorage.getItem(SAVED) ?? 'null') as Saved | null;
    return v && Array.isArray(v.ids) && Array.isArray(v.answers) && Array.isArray(v.seen) ? v : null;
  } catch { return null; }
}

/** Where links really go and what the mail provider proved: what someone can look up in a real mailbox. */
function Evidence({ report }: { report: Report }) {
  const links = report.links.filter((l) => l.source === 'html' || l.source === 'text');
  const { spf, dkim, dmarc } = report.auth;
  const reply = report.email.replyTo[0];
  return (
    <div className="mt-3 border-t border-[var(--border)] pt-2 text-xs text-[var(--text-2)]">
      {links.length > 0 && (
        <ul className="space-y-1" aria-label="Links in this email">
          {links.slice(0, 5).map((l) => <li key={l.href}>Link {l.text && l.text !== l.href ? `“${l.text.slice(0, 80)}” ` : ''}goes to <span className="break-all font-mono text-[11px]" translate="no">{l.resolved}</span></li>)}
        </ul>
      )}
      <details className="mt-1.5">
        <summary className="cursor-pointer font-medium">Show sender checks</summary>
        <p className="mt-1">Provider’s results: SPF {spf}, DKIM {dkim}, DMARC {dmarc}. {dmarc === 'pass' ? 'The address is real, which doesn’t say the person behind it is honest.' : 'Nobody proved that this address sent it.'}</p>
        {reply && reply.address !== report.email.from?.address && <p className="mt-1">Replies go to <span className="font-mono text-[11px]" translate="no">{reply.address}</span></p>}
      </details>
    </div>
  );
}

/** Practice: is this email a scam? Then Unmask shows why. For people, schools and team training. */
export function Practice() {
  const [saved] = useState(loadSaved);
  const [code, setCode] = useState(() => new URLSearchParams(location.search).get('set') ?? '');
  const [topic, setTopic] = useState<'all' | 'home' | 'work'>('all');
  const [seen, setSeen] = useState<string[]>(saved?.seen ?? []);
  const [round, setRound] = useState(() => {
    const old = saved?.ids.map((id) => PRACTICE.find((p) => p.id === id)).filter((p): p is PracticeItem => !!p);
    return !code && old?.length === ROUND ? old : pickRound(PRACTICE, ROUND, code ? seeded(code) : Math.random);
  });
  const [answers, setAnswers] = useState<Answer[]>(() => (code ? [] : saved?.answers ?? []));
  const [at, setAt] = useState(answers.length);
  const [answer, setAnswer] = useState<boolean | null>(null);
  const right = answers.filter((a) => a.scam === a.said).length;
  const verdictRef = useRef<HTMLParagraphElement>(null);
  const [report, setReport] = useState<Report | null>(null);
  const item = round[at];

  useEffect(() => {
    setReport(null);
    if (item) void analyzeRawEmail(item.raw).then(setReport);
  }, [item]);

  const shown = useMemo(() => {
    if (!report) return null;
    return { from: report.email.from, subject: report.email.subject, text: report.previewText };
  }, [report]);

  useEffect(() => {
    try { sessionStorage.setItem(SAVED, JSON.stringify({ ids: round.map((r) => r.id), answers, seen })); } catch { /* private window */ }
  }, [round, answers, seen]);

  const start = (t = topic, c = code) => {
    const nowSeen = [...new Set([...seen, ...round.slice(0, answers.length).map((r) => r.id)])];
    setSeen(nowSeen);
    const pool = t === 'all' ? PRACTICE : PRACTICE.filter((p) => p.topic === t);
    setRound(pickRound(pool, Math.min(ROUND, pool.length), c ? seeded(c) : Math.random, c ? [] : nowSeen));
    setAt(0);
    setAnswers([]);
    setAnswer(null);
  };

  if (!item) {
    return <Finished right={right} of={round.length} answers={answers} missed={round.filter((r) => answers.some((a) => a.id === r.id && a.scam !== a.said))} code={code} onAgain={() => { setCode(''); start(topic, ''); }} />;
  }

  const choose = (scam: boolean) => {
    if (answer !== null) return;
    setAnswer(scam);
    setAnswers((a) => [...a, { id: item.id, subject: shown?.subject ?? item.id, scam: item.scam, said: scam }]);
    requestAnimationFrame(() => verdictRef.current?.focus());
  };
  const correct = answer !== null && answer === item.scam;

  return (
    <main className="mx-auto max-w-[680px] px-4 py-8 text-[var(--text)]">
      <div className="flex items-baseline justify-between">
        <h1 className="text-lg font-semibold">Spot the scam</h1>
        <p className="text-xs text-[var(--text-3)]" aria-label="Progress">Email {at + 1} of {round.length} · {right} right</p>
      </div>
      <p className="mt-1 text-sm text-[var(--text-2)]">Made-up emails built like real ones. Nothing here can be clicked.</p>
      {at === 0 && answer === null && (
        <div className="mt-3 flex flex-wrap items-end gap-3 text-xs text-[var(--text-2)]">
          <label>Emails about{' '}
            <select className="rounded-lg border border-[var(--border)] bg-[var(--surface)] px-2 py-1.5" value={topic} onChange={(e) => { const t = e.target.value as typeof topic; setTopic(t); start(t); }}>
              <option value="all">everything</option>
              <option value="home">home and family</option>
              <option value="work">paying bills at work</option>
            </select>
          </label>
          <label>Class code (optional){' '}
            <input className="w-28 rounded-lg border border-[var(--border)] bg-[var(--surface)] px-2 py-1.5" value={code} maxLength={40} onChange={(e) => { setCode(e.target.value); start(topic, e.target.value); }} aria-describedby="code-help" />
          </label>
          <span id="code-help">Everyone who types the same code gets the same emails.</span>
        </div>
      )}

      <Card className="mt-4" aria-label="Practice email">
        {shown ? (
          <>
            <p className="text-xs text-[var(--text-3)]">From: <span className="font-mono">{shown.from ? `${shown.from.name ? `${shown.from.name} ` : ''}<${shown.from.address}>` : 'unknown'}</span></p>
            <p className="mt-0.5 text-sm font-semibold">{shown.subject}</p>
            <p className="mt-2 whitespace-pre-wrap text-sm text-[var(--text-2)]">{shown.text || '(no text)'}</p>
            {report && <Evidence report={report} />}
          </>
        ) : (
          <p className="text-sm text-[var(--text-3)]">Loading…</p>
        )}
      </Card>

      {answer === null ? (
        <div className="mt-4 flex justify-center gap-2">
          <Button onClick={() => choose(true)}>It’s a scam</Button>
          <Button onClick={() => choose(false)}>It’s real</Button>
        </div>
      ) : (
        <div className="mt-4">
          <p className={`text-sm font-semibold ${correct ? 'text-[var(--good)]' : 'text-[var(--bad)]'}`} role="status" tabIndex={-1} ref={verdictRef}>
            {correct ? 'Right.' : 'Not this time.'} This email is {item.scam ? 'a scam' : 'real'}.
          </p>
          <p className="mt-1 text-sm">{item.lesson}</p>
          {report && (
            <div className="mt-3">
              <PlainCard report={report} />
            </div>
          )}
          <div className="mt-4 text-center">
            <Button variant="primary" onClick={() => { setAt((a) => a + 1); setAnswer(null); }}>
              {at + 1 < round.length ? 'Next email' : 'See my score'}
            </Button>
          </div>
        </div>
      )}
    </main>
  );
}

/** The end of a round: the score, counted on this device, and a certificate to print for a perfect one. */
function Finished({ right, of, answers, missed, code, onAgain }: { right: number; of: number; answers: Answer[]; missed: PracticeItem[]; code: string; onAgain: () => void }) {
  const [name, setName] = useState('');
  useEffect(() => {
    void recordStat({ type: 'practice', right, of });
  }, [right, of]);
  const perfect = right === of;
  const scams = answers.filter((a) => a.scam), real = answers.filter((a) => !a.scam);
  const download = () => {
    const url = URL.createObjectURL(new Blob([answersCsv(answers)], { type: 'text/csv' }));
    Object.assign(document.createElement('a'), { href: url, download: `unmask-practice${code ? `-${code.replace(/[^\w-]+/g, '-')}` : ''}.csv` }).click();
    setTimeout(() => URL.revokeObjectURL(url), 5000);
  };
  return (
    <main className="mx-auto max-w-[680px] px-4 py-10 text-center text-[var(--text)]">
      <div className="print:hidden">
        <h1 className="text-xl font-semibold">You got {right} of {of} right</h1>
        <p className="mt-1 text-sm text-[var(--text-2)]">Scams caught: {scams.filter((a) => a.said).length} of {scams.length}. Real emails recognised: {real.filter((a) => !a.said).length} of {real.length}.</p>
        <p className="mt-2 text-sm text-[var(--text-2)]">{perfect ? 'Perfect. Scammers will have a hard time with you.' : right >= of * 0.7 ? 'Well done. The ones you missed are below: those are the tricks that work.' : 'These are hard on purpose. The lessons are what count: who really sent it, and what it asks you to do.'}</p>
        <Button variant="primary" className="mt-4" onClick={onAgain}>Practise again</Button>
        <Button className="ml-2 mt-4" onClick={download}>Download my answers</Button>
        {missed.length > 0 && (
          <section className="mt-6 text-left" aria-label="The ones you missed">
            <h2 className="text-sm font-semibold">The ones you missed</h2>
            <ul className="mt-2 space-y-2 text-sm">
              {missed.map((m) => <li key={m.id} className="rounded-xl border border-[var(--border)] bg-[var(--surface)] p-3"><span className="font-semibold">{answers.find((a) => a.id === m.id)?.subject}</span> was {m.scam ? 'a scam' : 'real'}. <span className="text-[var(--text-2)]">{m.lesson}</span></li>)}
            </ul>
          </section>
        )}
        {perfect && (
          <div className="mx-auto mt-6 max-w-[360px] rounded-xl border border-[var(--border)] bg-[var(--surface)] p-4 text-left text-sm">
            <p className="font-semibold">Print a Scam Spotter certificate</p>
            <label className="mt-2 block text-xs text-[var(--text-2)]" htmlFor="cert-name">Name on the certificate</label>
            <input id="cert-name" className="mt-1 w-full rounded-lg border border-[var(--border)] bg-[var(--bg)] px-2 py-1.5" value={name} onChange={(e) => setName(e.target.value)} placeholder="Your name" />
            <Button className="mt-2" onClick={() => window.print()} disabled={!name.trim()}>Print certificate</Button>
          </div>
        )}
      </div>
      {perfect && (
        <section className="hidden print:block print:pt-24" aria-label="Certificate">
          <p className="text-sm uppercase tracking-[0.3em]">Unmask</p>
          <h2 className="mt-6 text-4xl font-bold">Scam Spotter</h2>
          <p className="mt-8 text-lg">This certifies that</p>
          <p className="mt-2 text-3xl font-semibold">{name}</p>
          <p className="mt-8 text-lg">spotted every scam and every real email in a round of {of},</p>
          <p className="text-lg">on {new Date().toLocaleDateString(undefined, { year: 'numeric', month: 'long', day: 'numeric' })}.</p>
        </section>
      )}
    </main>
  );
}
