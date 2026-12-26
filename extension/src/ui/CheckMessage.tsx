import { useEffect, useRef, useState } from 'react';
import { analyzePasted, type PastedKind } from '../core/pasted';
import type { Report } from '../core/types';
import { PlainCard, VerdictCard } from './components/Overview';
import { ScoreBreakdownCard } from './components/ScoreBreakdownCard';
import { ShareCard } from './components/ShareCard';
import { Button } from './components/ui';

const SAMPLES = [
  { label: 'Parcel fee text', text: 'USPS: Your package is on hold due to an unpaid $1.99 fee. Pay within 24 hours or it will be returned: https://usps-redelivery-fee.top/pay' },
  { label: 'Bank alert', text: 'HDFC Bank: Your account will be blocked today. Update your KYC now at http://hdfc-kyc-update.in-verify.xyz to avoid suspension.' },
  { label: 'A look-alike link', text: 'paypa1-secure.top/signin' },
];

const KIND: Record<PastedKind, string> = { email: 'Full email', message: 'Message', link: 'Link' };

/** Paste a text message, a WhatsApp chat, a link or a whole email, and check it on this device. */
export function CheckMessage() {
  const [text, setText] = useState('');
  const [result, setResult] = useState<(Report & { kind: PastedKind }) | null>(null);
  const [busy, setBusy] = useState(false);

  const [failed, setFailed] = useState(false);
  const [checked, setChecked] = useState('');
  const run = useRef(0);
  const resultRef = useRef<HTMLElement>(null);

  const check = async (value = text) => {
    if (!value.trim()) return;
    const mine = ++run.current;
    setBusy(true);
    setFailed(false);
    setResult(null);
    try {
      const r = await analyzePasted(value);
      if (mine !== run.current) return;
      setResult(r);
      setChecked(value);
    } catch {
      if (mine === run.current) setFailed(true);
    } finally {
      if (mine === run.current) setBusy(false);
    }
  };

  // The answer can land below the fold: bring it into view and tell screen readers where it is.
  useEffect(() => {
    if (!result) return;
    resultRef.current?.scrollIntoView?.({ block: 'nearest', behavior: 'smooth' });
    resultRef.current?.querySelector<HTMLElement>('h2')?.focus({ preventScroll: true });
  }, [result]);
  const stale = result !== null && text !== checked;

  return (
    <main className="mx-auto max-w-[680px] px-4 py-10 text-[var(--text)]">
      <h1 className="text-2xl font-semibold tracking-tight">Check a message</h1>
      <p id="pasted-help" className="mt-1 text-sm text-[var(--text-2)]">
        Paste a text message, a WhatsApp or Telegram message, a link, or a whole email with its headers. It is checked here, on your device, and not sent anywhere.
      </p>
      <label htmlFor="pasted" className="sr-only">Message to check</label>
      <textarea
        id="pasted"
        className="mt-4 h-40 w-full resize-y rounded-xl border border-[var(--border)] bg-[var(--surface)] p-3 font-mono text-[13px] outline-none focus:border-[var(--accent)]"
        placeholder="Paste the message or link here"
        aria-describedby="pasted-help"
        value={text}
        onChange={(e) => setText(e.target.value)}
        onKeyDown={(e) => { if (e.key === 'Enter' && (e.metaKey || e.ctrlKey)) void check(); }}
      />
      <div className="mt-2 flex flex-wrap items-center gap-2">
        <Button variant="primary" onClick={() => void check()} disabled={busy || !text.trim()}>{busy ? 'Checking…' : 'Check it'}</Button>
        <span className="text-xs text-[var(--text-3)]">or try:</span>
        {SAMPLES.map((s) => (
          <button key={s.label} type="button" className="rounded-full border border-[var(--border)] px-2.5 py-1 text-xs text-[var(--text-2)] hover:text-[var(--text)]" onClick={() => { setText(s.text); void check(s.text); }}>
            {s.label}
          </button>
        ))}
      </div>
      {failed && <p role="alert" className="mt-4 rounded-xl border border-[var(--bad)]/40 bg-[var(--bad-soft)] p-3 text-sm">Unmask couldn’t check this. Not checked doesn’t mean safe, so treat it with care.</p>}
      {result && (
        <section ref={resultRef} className={`mt-6 scroll-mt-4 ${stale ? 'opacity-50' : ''}`} aria-label="Result">
          <h2 tabIndex={-1} className="mb-2 text-[11px] font-semibold uppercase tracking-wider text-[var(--text-3)]">{KIND[result.kind]} checked</h2>
          {stale && <p role="status" className="mb-2 text-xs font-medium text-[var(--warn)]">You changed the text. Press “Check it” for a new answer.</p>}
          {result.kind === 'email' && <VerdictCard report={result} />}
          <PlainCard report={result} headline={result.kind !== 'email'} />
          <ScoreBreakdownCard report={result} />
          <ShareCard report={result} />
          {result.kind !== 'email' && (
            <p className="mt-3 text-xs text-[var(--text-3)]">A message has no sender we can check, so only its links and wording are judged. A clean result is not a promise it is safe.</p>
          )}
        </section>
      )}
    </main>
  );
}
