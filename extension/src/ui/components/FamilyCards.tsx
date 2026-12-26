import { useEffect, useState } from 'react';
import type { Report } from '../../core/types';
import { askHelperLink, validHelper, type MailHome } from '../../lib/family';
import { badges, thisAndLastWeek, weekSentence, type Stats } from '../../lib/stats';
import { loadStats } from '../../lib/statsStore';
import { Card } from './ui';

/** "Not sure? Ask Sam": a ready-written email to the person the user trusts, sent from their own mail app. */
export function AskHelperCard({ report, name, email, phone, home }: { report: Report; name: string; email: string; phone?: string; home?: MailHome }) {
  const helper = { name, email };
  if (!validHelper(helper) || report.verdict === 'clear') return null;
  const who = name.trim() || 'your helper';
  return (
    <Card className="mt-3 border-[var(--accent-border)] bg-[var(--accent-soft)]" aria-label="Ask for help">
      <p className="text-sm font-semibold">Not sure? Ask {who} before you do anything.</p>
      <p className="mt-0.5 text-xs text-[var(--text-2)]">Opens a message to {email} with what Unmask found. You choose whether to send it.{phone ? ` Or call ${phone}.` : ''}</p>
      <a className="mt-2 inline-flex items-center rounded-lg bg-[var(--accent)] px-3 py-1.5 text-xs font-semibold text-[var(--on-accent)]" href={askHelperLink(helper, report, home)} target="_blank" rel="noopener noreferrer">
        Ask {who}
      </a>
    </Card>
  );
}

/** What Unmask did this week, counted only on this device. */
export function WeeklyCard() {
  const [stats, setStats] = useState<Stats | null>(null);
  useEffect(() => {
    void loadStats().then(setStats);
  }, []);
  if (!stats) return null;
  const { thisWeek, lastWeek } = thisAndLastWeek(stats);
  const earned = badges(stats);
  if (!thisWeek.checked && !lastWeek?.checked && !earned.length) return null;
  return (
    <div className="mx-auto mt-3 max-w-[340px] rounded-2xl border border-[var(--border)] bg-[var(--surface)] p-3 text-left text-xs shadow-[var(--shadow)]" aria-label="This week">
      {earned.length > 0 && (
        <ul className="mb-2 flex flex-wrap gap-1.5" aria-label="Badges">
          {earned.map((b) => (
            <li key={b} className="rounded-full border border-[var(--accent-border)] bg-[var(--accent-soft)] px-2 py-0.5 text-[10px] font-semibold text-[var(--accent)]">{b}</li>
          ))}
        </ul>
      )}
      <p className="font-semibold text-[var(--text)]">This week, Unmask {weekSentence(thisWeek)}.</p>
      {lastWeek && lastWeek.checked > 0 && <p className="mt-1 text-[var(--text-3)]">Last week it {weekSentence(lastWeek)}.</p>}
      <p className="mt-1.5 text-[10px] text-[var(--text-3)]">Counted on this device only.</p>
    </div>
  );
}
