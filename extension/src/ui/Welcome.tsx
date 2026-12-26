import { useEffect, useState } from 'react';
import { analyzeRawEmail } from '../core/analyze';
import type { Report } from '../core/types';
import { EXAMPLE_EMAIL } from '../demo/example';
import { PlainCard } from './components/Overview';
import { browser } from 'wxt/browser';
import { loadSettings, patchSettings, setLookups } from '../lib/settings';
import { Button, Card } from './components/ui';

const MAIL = ['https://mail.google.com/*', 'https://outlook.live.com/*', 'https://outlook.office.com/*', 'https://outlook.office365.com/*', 'https://outlook.cloud.microsoft/*'];

/** A mailbox opened before Unmask was installed has no warnings until it is reloaded. */
function LastStep() {
  const [open, setOpen] = useState<number[] | null>(null);
  const [done, setDone] = useState(false);
  useEffect(() => {
    void Promise.resolve(browser.tabs?.query({ url: MAIL }) ?? []).then((t) => setOpen(t.flatMap((x) => (x.id === undefined ? [] : [x.id]))), () => setOpen([]));
  }, []);
  if (open === null) return null;
  return (
    <Card className="mt-3 flex flex-wrap items-center gap-3" aria-label="Start using Unmask">
      <p className="mr-auto text-sm" role="status">
        {done ? <><strong>Ready.</strong> Open any email to see Unmask at work.</> : open.length ? <><strong>One step left:</strong> your mailbox was open before Unmask was added. Reload it, after saving any draft.</> : <><strong>Ready.</strong> Open your mailbox and click any email.</>}
      </p>
      {open.length > 0 && !done ? (
        <Button variant="primary" onClick={() => void Promise.all(open.map((id) => browser.tabs.reload(id))).then(() => { setDone(true); return browser.tabs.update(open[0]!, { active: true }); })}>Reload my mailbox</Button>
      ) : (
        <a className="rounded-lg bg-[var(--accent)] px-3 py-1.5 text-xs font-semibold text-[var(--on-accent)]" href="https://mail.google.com/" target="_blank" rel="noopener noreferrer">Open Gmail</a>
      )}
    </Card>
  );
}

/**
 * Shown once, right after install: the real analysis running on a made-up
 * phishing email, so people see what a warning looks like before the first
 * real one, and know where to find Unmask.
 */
export function Welcome() {
  const [report, setReport] = useState<Report | null>(null);
  const [simple, setSimple] = useState(false);
  const [lookups, setLook] = useState<boolean | null>(null);
  const show = (s: { autoDomainAge: boolean; domainIntel: boolean }) => setLook(s.autoDomainAge || s.domainIntel);
  const choose = async (on: boolean) => show(await setLookups({ autoDomainAge: on, domainIntel: on }));
  useEffect(() => void loadSettings().then((s) => { show(s); setSimple(s.simpleMode); }), []);
  const pick = (on: boolean) => { setSimple(on); void patchSettings({ simpleMode: on }); };
  useEffect(() => {
    void analyzeRawEmail(EXAMPLE_EMAIL).then(setReport);
  }, []);
  const reasons = report?.findings.filter((f) => f.points > 0 && f.severity !== 'info').slice(0, 4) ?? [];

  return (
    <main className="mx-auto max-w-[760px] px-4 py-8 text-[var(--text)]">
      <div className="flex items-center gap-3">
        <img src="/icon/128.png" alt="" className="h-12 w-12" />
        <div>
          <h1 className="text-xl font-semibold">Unmask is on</h1>
          <p className="text-sm text-[var(--text-2)]">It checks every email you open in Gmail or Outlook. Your emails are read on this computer and never sent to anyone.</p>
        </div>
      </div>

      <LastStep />

      <Card className="mt-3" aria-label="How much to show">
        <p className="text-sm font-semibold">How much should Unmask show you?</p>
        <div className="mt-2 flex flex-wrap items-center gap-2" role="group" aria-label="How much to show">
          <Button variant={simple ? 'secondary' : 'primary'} aria-pressed={!simple} onClick={() => pick(false)}>Everything: every check and detail</Button>
          <Button variant={simple ? 'primary' : 'secondary'} aria-pressed={simple} onClick={() => pick(true)}>Just the answer, in plain words</Button>
          <span className="text-xs text-[var(--text-3)]">Change it any time in Settings → Appearance and reading.</span>
        </div>
      </Card>

      <Card className="mt-3" aria-label="One choice">
        <p className="text-sm font-semibold">May Unmask look up websites named in an email?</p>
        <p className="mt-1 text-sm text-[var(--text-2)]">
          Scammers use brand-new websites. When you open the full report, Unmask can ask three public registries (rdap.org, crt.sh and Google’s DNS) how old the sender’s and links’ websites are. They see only a name such as <span className="font-mono">example.com</span>, never the email, but that can hint at who writes to you.
        </p>
        <div className="mt-3 flex flex-wrap items-center gap-2" role="group" aria-label="Look up websites">
          <Button variant={lookups ? 'primary' : 'secondary'} aria-pressed={lookups === true} onClick={() => void choose(true)}>Yes, look them up</Button>
          <Button variant={lookups === false ? 'primary' : 'secondary'} aria-pressed={lookups === false} onClick={() => void choose(false)}>No, check on this computer only</Button>
          <span className="text-xs text-[var(--text-3)]" role="status">{lookups === null ? '' : lookups ? 'Lookups are on.' : 'Lookups are off.'} Change it any time in Settings → Privacy.</span>
        </div>
      </Card>

      <h2 className="mt-8 text-sm font-semibold uppercase tracking-wide text-[var(--text-3)]">This is what a warning looks like</h2>
      <p className="mt-1 text-sm text-[var(--text-2)]">Unmask just checked a made-up scam email, the way it will check yours:</p>
      <Card className="mt-3">
        <p className="text-xs text-[var(--text-3)]">From: <span className="font-mono">PayPal Service &lt;billing@paypa1-support.example&gt;</span></p>
        <p className="mt-0.5 text-sm font-semibold">Your account has been limited - action required within 24 hours</p>
        {report && (
          <div className="mt-3 rounded-lg border-t-4 border-[var(--bad)] bg-[var(--bad-soft)] p-3" role="alert" aria-label="Example warning">
            <p className="text-sm font-semibold text-[var(--bad)]">⚠ Unmask: High risk ({report.score}/100)</p>
            <ul className="mt-1 list-disc pl-5 text-sm">
              {reasons.map((f) => (
                <li key={f.id}>{f.plain ?? f.title}</li>
              ))}
            </ul>
          </div>
        )}
      </Card>
      {report && (
        <div className="mt-3">
          <PlainCard report={report} />
        </div>
      )}

      <h2 className="mt-8 text-sm font-semibold uppercase tracking-wide text-[var(--text-3)]">Three things to know</h2>
      <ol className="mt-2 list-decimal space-y-2 pl-5 text-sm">
        <li><strong>Warnings appear inside your inbox</strong>: a red or amber banner on risky emails, and a stop before a risky link opens.</li>
        <li><strong>Click the Unmask icon</strong> in the toolbar (pin it with the puzzle-piece menu) for the full report on the email you have open. It also has <em>See an example phishing email</em>.</li>
        <li><strong>Helping someone else?</strong> In Settings → Family mode, add yourself as their helper: risky emails then show “Ask you” instead of “Open anyway”.</li>
      </ol>
      <p className="mt-6 text-xs text-[var(--text-3)]">
        <a className="text-[var(--accent)]" href="/practice.html">Practise spotting scams</a> ·{' '}
        <a className="text-[var(--accent)]" href="https://praneeth132006.github.io/Unmask/guide.html" target="_blank" rel="noopener noreferrer">Read the user guide</a> ·{' '}
        <a className="text-[var(--accent)]" href="https://praneeth132006.github.io/Unmask/privacy.html" target="_blank" rel="noopener noreferrer">Privacy</a>
      </p>
    </main>
  );
}
