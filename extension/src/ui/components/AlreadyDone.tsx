import { useState } from 'react';
import type { Report } from '../../core/types';
import { COUNTRY_HELP, countryFrom } from '../../data/reporting';
import { HAPPENED, type Happened } from '../../lib/afterwards';
import { askHelperLink, validHelper, type Helper, type MailHome } from '../../lib/family';
import { Button, Card } from './ui';

const link = 'font-medium text-[var(--accent)] underline';

/** "I already clicked or paid": calm next steps for what happened, and who to call in this country. */
export function AlreadyDone({ report, helper, home, onClose }: { report: Report; helper?: Helper; home?: MailHome; onClose: () => void }) {
  const [what, setWhat] = useState<Happened | null>(null);
  const [country, setCountry] = useState(() => countryFrom(navigator.languages ?? []) ?? '');
  const chosen = HAPPENED.find((h) => h.id === what);
  const help = COUNTRY_HELP[country];
  const lines = help ? (what === 'money' || what === 'card' ? [...help.money, ...help.report] : [...help.report, ...(what === 'call' ? help.money : [])]) : [];
  return (
    <Card className="mt-3 border-[var(--warn)]" aria-label="What to do if you already clicked or paid">
      <h3 className="text-sm font-semibold" tabIndex={-1} ref={(el) => { if (!what) el?.focus({ preventScroll: true }); }}>{chosen ? 'Do this now, in this order' : 'What happened?'}</h3>
      {!chosen && (
        <>
          <p className="mt-0.5 text-xs text-[var(--text-2)]">It happens to careful people too. Pick the closest one:</p>
          <div className="mt-2 grid gap-1.5">
            {HAPPENED.map((h) => (
              <Button key={h.id} className="!justify-start text-left" onClick={() => setWhat(h.id)}>{h.label}</Button>
            ))}
          </div>
        </>
      )}
      {chosen && (
        <div role="status">
          <ol className="mt-2 list-decimal space-y-1.5 pl-5 text-[13px] leading-snug">
            {chosen.steps.map((s) => <li key={s}>{s}</li>)}
          </ol>
          <div className="mt-3 border-t border-[var(--border)] pt-2.5 text-xs">
            <label className="flex flex-wrap items-center gap-2 font-semibold">
              Who to tell in
              <select className="rounded-md border border-[var(--border-strong)] bg-[var(--surface)] px-1.5 py-1 font-normal" value={country} onChange={(e) => setCountry(e.target.value)}>
                <option value="">another country</option>
                {Object.entries(COUNTRY_HELP).map(([k, c]) => <option key={k} value={k}>{c.name}</option>)}
              </select>
            </label>
            {help ? (
              <ul className="mt-1.5 list-disc space-y-1 pl-4">
                {lines.map((l) => (
                  <li key={l.text}>
                    {l.text}{' '}
                    {'tel' in l && l.tel && <a className={link} href={`tel:${l.tel}`}>Call</a>}{' '}
                    {l.url && <a className={link} href={l.url} target="_blank" rel="noopener noreferrer">Open the page</a>}
                    {'email' in l && l.email && <a className={link} href={`mailto:${l.email}`}>{l.email}</a>}
                  </li>
                ))}
              </ul>
            ) : (
              <p className="mt-1.5 text-[var(--text-2)]">Call your bank first if money or bank details are involved, then the police. Many countries also have a national cybercrime page.</p>
            )}
          </div>
          {helper && validHelper(helper) && (
            <a className="mt-2.5 inline-flex rounded-lg border border-[var(--border-strong)] px-3 py-1.5 text-xs font-semibold" href={askHelperLink(helper, report, home, chosen.said)} target="_blank" rel="noopener noreferrer">
              Tell {helper.name.trim() || 'my helper'}{helper.phone ? ` (or call ${helper.phone})` : ''}
            </a>
          )}
        </div>
      )}
      <div className="mt-2.5 flex gap-1.5">
        {chosen && <Button onClick={() => setWhat(null)}>Something else happened</Button>}
        {chosen && <Button onClick={() => window.print()}>Print</Button>}
        <Button variant="ghost" onClick={onClose}>Close</Button>
      </div>
    </Card>
  );
}
