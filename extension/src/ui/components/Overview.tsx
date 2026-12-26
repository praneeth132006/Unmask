import { useState, type ReactNode } from 'react';
import { confirmPayees } from '../../lib/historyStore';
import { FeedbackCard } from './FeedbackCard';
import { ScoreBreakdownCard } from './ScoreBreakdownCard';
import { ShareCard } from './ShareCard';
import { RadarReport } from './RadarReport';
import type { Finding, Report, TabId } from '../../core/types';
import { Card, SEVERITY_STYLE, SectionTitle } from './ui';
import { Icon } from './Icon';
import { targetHint } from '../targets';
import { lessonFor, LESSONS_URL } from '../../core/lessons';
import { plainSummary } from '../../core/plain';
import { concernsHeading, isNotChecked, trackerChipLabel, verdictLabel } from '../../core/facts';
import { registrableDomain } from '../../lib/domain';
import { AlreadyDone } from './AlreadyDone';
import type { Helper, MailHome } from '../../lib/family';
import { Button } from './ui';
import { hypotheses, limitations } from '../../core/assessment';

const VERDICT = {
  high: {
    ring: 'var(--bad)',
    text: 'text-[var(--bad)]',
    bg: 'bg-[var(--bad-soft)]',
    border: 'border-[var(--bad)]/25',
  },
  suspicious: {
    ring: 'var(--warn)',
    text: 'text-[var(--warn)]',
    bg: 'bg-[var(--warn-soft)]',
    border: 'border-[var(--warn)]/25',
  },
  clear: {
    ring: 'var(--good)',
    text: 'text-[var(--good)]',
    bg: 'bg-[var(--good-soft)]',
    border: 'border-[var(--good)]/25',
  },
} as const;

const NOT_CHECKED = { ring: 'var(--text-3)', text: 'text-[var(--text)]', bg: 'bg-[var(--surface-2)]', border: 'border-[var(--border-strong)]' };

function ScoreRing({ score, color }: { score: number; color: string }) {
  const r = 24;
  const c = 2 * Math.PI * r;
  return (
    <svg viewBox="0 0 60 60" className="h-[60px] w-[60px] shrink-0" role="img" aria-label={`Risk score ${score} out of 100`}>
      <circle cx="30" cy="30" r={r} fill="none" strokeWidth="6" stroke="var(--border)" />
      <circle
        cx="30"
        cy="30"
        r={r}
        fill="none"
        strokeWidth="6"
        strokeLinecap="round"
        stroke={color}
        strokeDasharray={`${Math.max(score, 1) / 100 * c} ${c}`}
        transform="rotate(-90 30 30)"
      />
      <text x="30" y="31" textAnchor="middle" dominantBaseline="middle" fill="var(--text)" fontSize="17" fontWeight="700">
        {score}
      </text>
    </svg>
  );
}

/** The address in full, with the part that decides who it is in bold. */
function Address({ address }: { address: string }) {
  const org = registrableDomain(address.split('@').pop() ?? '');
  const at = org ? address.toLowerCase().lastIndexOf(org) : -1;
  return (
    <span className="break-all font-mono text-[12px] text-[var(--text)]">
      {at < 0 ? address : <>{address.slice(0, at)}<strong>{address.slice(at)}</strong></>}
    </span>
  );
}

export function VerdictCard({ report, simple = false }: { report: Report; simple?: boolean }) {
  const unread = isNotChecked(report);
  const v = unread ? NOT_CHECKED : VERDICT[report.verdict];
  const label = verdictLabel(report);
  const note = label === 'Low risk' ? 'Nothing typical of phishing. A few minor points are listed below; they are worth knowing, not alarming.' : plainSummary(report).headline;
  const from = report.email.from;
  const mark = unread ? '?' : report.verdict === 'clear' ? '✓' : '!';
  return (
    <section className={`rounded-xl border ${v.border} ${v.bg} p-3`} aria-label="Verdict">
      <div className="flex items-center gap-3">
        {unread || simple ? <span className={`flex h-[52px] w-[52px] shrink-0 items-center justify-center rounded-full border-[5px] text-xl font-bold ${v.text}`} style={{ borderColor: v.ring }} aria-hidden="true">{mark}</span> : <ScoreRing score={report.score} color={v.ring} />}
        <div className="min-w-0">
          <h2 id="unmask-verdict" tabIndex={-1} className={`text-[16px] font-semibold ${v.text}`}>{label}</h2>
          <p className="mt-0.5 text-xs leading-snug text-[var(--text-2)]">{note}</p>
        </div>
      </div>
      <div className="mt-3 border-t border-[var(--border)] pt-2.5 text-xs">
        <div>{from ? <Address address={from.address} /> : 'Unknown sender'}</div>
        {from?.name && <div className="text-[11px] text-[var(--text-2)]">calls itself “{from.name.length > 60 ? `${from.name.slice(0, 60)}…` : from.name}”</div>}
        <div className="mt-1 line-clamp-2 break-words font-medium text-[var(--text)]" title={report.email.subject}>
          {report.email.subject || '(no subject)'}
        </div>
      </div>
    </section>
  );
}

function SummaryChips({ report, onOpen }: { report: Report; onOpen: (tab: TabId) => void }) {
  const flaggedLinks = report.links.filter((l) => l.flags.some((f) => f.severity !== 'info' && f.severity !== 'low')).length;
  const riskyFiles = report.attachments.filter((a) => a.flags.length).length;
  const trackers = report.trackers.pixels.length + report.trackers.trackedLinkCount;
  const trackerLabel = trackerChipLabel(report);
  // A replayed or forged-stamp email "passes" by design; don't call it verified.
  const authTricked = report.findings.some((f) => ['dkim-replay', 'auth-results-forged', 'multiple-from'].includes(f.id) || f.id.startsWith('dkim-added-'));
  const authOk = report.auth.dmarc === 'pass' && !authTricked;
  const authBad = report.auth.dmarc === 'fail' || report.auth.spf === 'fail' || authTricked;
  const chips: { tab: TabId; label: string; tone: 'good' | 'bad' | 'warn' | 'info' }[] = [
    { tab: 'sender', label: authOk ? `Really from ${registrableDomain(report.email.from?.domain ?? '')}` : authTricked ? 'Signature passes, but misused' : authBad ? 'Sender not verified' : 'Sender unverified', tone: authOk ? 'good' : authBad ? 'bad' : 'warn' },
    { tab: 'links', label: report.links.length ? `${flaggedLinks}/${report.links.length} links flagged` : 'No links', tone: flaggedLinks ? 'bad' : 'good' },
    { tab: 'attachments', label: report.attachments.length ? `${riskyFiles}/${report.attachments.length} files risky` : 'No files', tone: riskyFiles ? 'bad' : 'good' },
    { tab: 'privacy', label: trackerLabel, tone: trackers ? 'warn' : 'good' },
  ];
  const tone = { good: 'text-[var(--good)]', bad: 'text-[var(--bad)]', warn: 'text-[var(--warn)]', info: 'text-[var(--info)]' };
  const dot = { good: 'bg-[var(--good)]', bad: 'bg-[var(--bad)]', warn: 'bg-[var(--warn)]', info: 'bg-[var(--info)]' };
  return (
    <div className="grid grid-cols-2 gap-1.5">
      {chips.map((c) => (
        <button
          key={c.tab}
          type="button"
          onClick={() => onOpen(c.tab)}
          className="flex items-center gap-1.5 rounded-lg border border-[var(--border)] bg-[var(--surface)] px-2 py-1.5 text-left text-[11px] font-medium shadow-[var(--shadow)] transition-colors hover:border-[var(--border-strong)] hover:bg-[var(--surface-2)]"
        >
          <span className={`h-1.5 w-1.5 shrink-0 rounded-full ${dot[c.tone]}`} aria-hidden="true" />
          <span className={`truncate ${tone[c.tone]}`}>{c.label}</span>
        </button>
      ))}
    </div>
  );
}

function FindingRow({ f, onHover, onOpen, lessons }: { f: Finding; onHover: (f: Finding | null) => void; onOpen: (f: Finding) => void; lessons?: Set<string> }) {
  const s = SEVERITY_STYLE[f.severity];
  const actionable = Boolean(f.target);
  // Each lesson is offered once per report, on the first red flag it explains.
  let lesson = f.points > 0 ? lessonFor(f.id) : null;
  if (lesson && lessons) {
    if (lessons.has(lesson.id)) lesson = null;
    else lessons.add(lesson.id);
  }
  return (
    <li id={`finding-${f.id}`} className={lesson ? 'pb-2' : ''}>
      <button
        type="button"
        disabled={!actionable}
        title={targetHint(f.target)}
        onMouseEnter={() => onHover(f)}
        onMouseLeave={() => onHover(null)}
        onFocus={() => onHover(f)}
        onBlur={() => onHover(null)}
        onClick={() => onOpen(f)}
        className="group flex w-full gap-2.5 px-3 py-2.5 text-left transition-colors enabled:hover:bg-[var(--surface-2)] disabled:cursor-default"
      >
        <span className={`mt-[7px] h-2 w-2 shrink-0 rounded-full ${s.dot}`} aria-hidden="true" />
        <span className="min-w-0 flex-1">
          <span className="sr-only">{s.label}: </span>
          <span className="block text-[13px] font-medium leading-snug text-[var(--text)]">{f.title}</span>
          {f.detail && <span className="mt-0.5 block break-words text-xs leading-snug text-[var(--text-2)]">{f.detail}</span>}
        </span>
        {actionable && <Icon name="chevron" className="mt-1 h-3.5 w-3.5 shrink-0 text-[var(--text-3)] opacity-0 transition-opacity group-hover:opacity-100" />}
      </button>
      {lesson && (
        <a
          className="ml-[30px] inline-flex items-center gap-1 rounded-md px-1 text-[11px] font-medium text-[var(--accent)] hover:underline"
          href={`${LESSONS_URL}#${lesson.id}`}
          target="_blank"
          rel="noopener noreferrer"
          title={lesson.summary}
        >
          How this trick works →
        </a>
      )}
    </li>
  );
}

/** After a phone call, the reader can tell Unmask the new bank account is right, so it stops warning about it. */
function PayeeConfirm({ report }: { report: Report }) {
  const [state, setState] = useState<'ask' | 'sure' | 'done' | 'failed'>('ask');
  if (!report.findings.some((f) => f.id === 'payee-changed' || f.id === 'payee-first')) return null;
  const name = report.email.from?.name || report.email.from?.address;
  return (
    <Card className="mt-3" aria-label="Bank account check">
      <p className="text-xs text-[var(--text)]" role="status">
        {state === 'done' ? `Saved. Unmask will warn you if ${name} gives another account.` : state === 'failed' ? 'It couldn’t be saved. Try again.' : `Did you call ${name}, on a number you already had, and hear that this account is right?`}
      </p>
      {state !== 'done' && (
        <div className="mt-2 flex gap-2">
          {state === 'sure' ? (
            <>
              <button type="button" className="rounded-lg border border-[var(--border)] px-2.5 py-1.5 text-xs font-medium" onClick={() => void confirmPayees(report).then(() => setState('done'), () => setState('failed'))}>
                I spoke to them. Accept it
              </button>
              <button type="button" className="rounded-lg px-2.5 py-1.5 text-xs text-[var(--text-2)]" onClick={() => setState('ask')}>
                Go back
              </button>
            </>
          ) : (
            <button type="button" className="rounded-lg border border-[var(--border)] px-2.5 py-1.5 text-xs font-medium" onClick={() => setState('sure')}>
              Yes, I called and checked
            </button>
          )}
        </div>
      )}
    </Card>
  );
}

function Group({ title, findings, onHover, onOpen, lessons }: { title: string; findings: Finding[]; onHover: (f: Finding | null) => void; onOpen: (f: Finding) => void; lessons?: Set<string> }) {
  const [all, setAll] = useState(false);
  if (!findings.length) return null;
  const shown = all || findings.length <= 6 ? findings : findings.slice(0, 5);
  return (
    <>
      <SectionTitle>{title}</SectionTitle>
      <Card className="!p-0 overflow-hidden">
        <ul className="divide-y divide-[var(--border)]">
          {shown.map((f) => (
            <FindingRow key={f.id} f={f} onHover={onHover} onOpen={onOpen} lessons={lessons} />
          ))}
        </ul>
        {shown.length < findings.length && (
          <button type="button" className="w-full border-t border-[var(--border)] px-3 py-2 text-xs font-medium text-[var(--accent)]" onClick={() => setAll(true)}>
            Show all {findings.length}
          </button>
        )}
      </Card>
    </>
  );
}

/** The analyst's reading: which kind of attack the evidence points to, and what couldn't be checked. */
export function AssessmentCard({ report }: { report: Report }) {
  const kinds = hypotheses(report);
  const limits = limitations(report);
  if (!kinds.length && !limits.length) return null;
  const tone = { high: 'text-[var(--bad)] bg-[var(--bad-soft)]', medium: 'text-[var(--warn)] bg-[var(--warn-soft)]', low: 'text-[var(--text-2)] bg-[var(--surface-2)]' } as const;
  return (
    <Card className="mt-3" aria-label="Assessment">
      {kinds.length > 0 && (
        <>
          <div className="text-[10px] font-semibold uppercase tracking-wider text-[var(--text-3)]">What this looks like</div>
          <ul className="mt-1.5 space-y-1.5">
            {kinds.slice(0, 3).map((h) => (
              <li key={h.kind} className="text-xs leading-snug">
                <span className="font-semibold text-[var(--text)]">{h.label}</span>
                <span className={`ml-1.5 rounded px-1.5 py-px text-[10px] font-semibold ${tone[h.confidence]}`}>{h.confidence} confidence</span>
                <span className="block text-[var(--text-2)]">{h.meaning}</span>
              </li>
            ))}
          </ul>
        </>
      )}
      {limits.length > 0 && (
        <details className={kinds.length ? 'mt-2.5 border-t border-[var(--border)] pt-2' : ''}>
          <summary className="cursor-pointer select-none text-[11px] font-medium text-[var(--accent)]">What Unmask couldn’t check ({limits.length})</summary>
          <ul className="mt-1.5 list-disc space-y-1 pl-4 text-[11px] leading-snug text-[var(--text-2)]">
            {limits.map((l) => (
              <li key={l}>{l}</li>
            ))}
          </ul>
        </details>
      )}
    </Card>
  );
}

/** "In plain words": the verdict as an everyday sentence, its reasons, and what to do. */
export function PlainCard({ report, headline = true }: { report: Report; /** Off where the verdict card above already says it. */ headline?: boolean }) {
  const p = plainSummary(report);
  const tone = report.verdict === 'high' ? 'var(--bad)' : report.verdict === 'suspicious' ? 'var(--warn)' : isNotChecked(report) ? 'var(--text)' : 'var(--good)';
  return (
    <Card className="mt-3" aria-label="In plain words">
      <div className="text-[10px] font-semibold uppercase tracking-wider text-[var(--text-3)]">In plain words</div>
      {headline && (
        <p className="mt-1 text-[15px] font-semibold leading-snug" style={{ color: tone }}>
          {p.headline}
        </p>
      )}
      {p.reasons.length > 0 && (
        <ul className="mt-1.5 space-y-1 text-[13px] leading-snug text-[var(--text)]">
          {p.reasons.map((r) => (
            <li key={r} className="flex gap-2">
              <span className="unmask-dot mt-[7px] h-1.5 w-1.5 shrink-0 rounded-full" style={{ background: tone }} aria-hidden="true" />
              {r}
            </li>
          ))}
        </ul>
      )}
      <p className="mt-2 rounded-lg bg-[var(--surface-2)] px-2.5 py-1.5 text-xs leading-snug text-[var(--text-2)]">
        <strong className="text-[var(--text)]">What to do: </strong>
        {p.action}
      </p>
    </Card>
  );
}

/** The first things to do, straight under the verdict. */
function ActionRow({ report, onReport, helper, home }: { report: Report; onReport?: ReportAction; helper?: Helper; home?: MailHome }) {
  const [note, setNote] = useState<{ ok: boolean; text: string } | null>(null);
  const [already, setAlready] = useState(false);
  if (report.verdict === 'clear') return null;
  return (
    <div className="mt-3">
      <div className="flex flex-wrap gap-1.5">
        {onReport && (
          <Button
            variant={report.verdict === 'high' ? 'primary' : 'secondary'}
            onClick={async () => {
              const r = await onReport.run();
              setNote(r.ok ? { ok: true, text: `${onReport.app} is asking you to confirm. Finish the report there.` } : { ok: false, text: r.error ?? `Could not open ${onReport.app}’s report menu.` });
            }}
          >
            <Icon name="flag" className="h-3.5 w-3.5" /> Report phishing in {onReport.app}
          </Button>
        )}
        <Button aria-expanded={already} onClick={() => setAlready(!already)}>I already clicked or paid</Button>
      </div>
      <p className={`text-xs ${note ? 'mt-1.5' : ''} ${note?.ok ? 'text-[var(--text-2)]' : 'text-[var(--bad)]'}`} role="status">{note?.text}</p>
      {already && <AlreadyDone report={report} helper={helper} home={home} onClose={() => setAlready(false)} />}
    </div>
  );
}

/** The mail app's own "report phishing", which asks the user to confirm. */
export interface ReportAction { app: 'Gmail' | 'Outlook'; run: () => Promise<{ ok: boolean; error?: string }> }

export function Overview({
  report,
  onReport,
  helper,
  home,
  exportCard,
  onHoverFinding,
  onOpenFinding,
  onOpenTab,
  canHighlight,
  privateReports = false,
  simple = false,
}: {
  simple?: boolean;
  onReport?: ReportAction;
  helper?: Helper;
  home?: MailHome;
  /** Everything for reporting elsewhere and exporting. */
  exportCard?: ReactNode;
  report: Report;
  onHoverFinding: (f: Finding | null) => void;
  onOpenFinding: (f: Finding) => void;
  onOpenTab: (tab: TabId) => void;
  canHighlight: boolean;
  /** The organisation doesn't allow reports to outside services. */
  privateReports?: boolean;
}) {
  const red = report.findings.filter((f) => f.points > 0 && f.severity !== 'info' && f.severity !== 'good');
  const good = report.findings.filter((f) => f.severity === 'good');
  const notes = report.findings.filter((f) => !red.includes(f) && !good.includes(f));
  const lessons = new Set<string>();
  const technical = (
    <>
      <SummaryChips report={report} onOpen={onOpenTab} />
      <AssessmentCard report={report} />
      {red.length > 0 && canHighlight && (
        <p className="mt-3 flex items-center gap-1.5 text-[11px] text-[var(--text-3)]">
          <Icon name="eye" className="h-3.5 w-3.5" /> Hover a red flag to see it in the email. Click it for details.
        </p>
      )}
      <Group title={concernsHeading(report, red.length)} findings={red} onHover={onHoverFinding} onOpen={onOpenFinding} lessons={lessons} />
      {!red.length && (
        <Card className="mt-4 text-center">
          <Icon name="check" className="mx-auto h-5 w-5 text-[var(--good)]" />
          <p className="mt-1 text-sm font-medium">No red flags from the local checks</p>
          <p className="mt-0.5 text-xs text-[var(--text-2)]">You can still scan links and files with the buttons in the Links and Files tabs.</p>
        </Card>
      )}
      <Group title="Good signs" findings={good} onHover={onHoverFinding} onOpen={onOpenFinding} />
      <Group title="Notes" findings={notes} onHover={onHoverFinding} onOpen={onOpenFinding} />
      <ScoreBreakdownCard report={report} />
    </>
  );
  if (isNotChecked(report)) return <PlainCard report={report} headline={false} />;
  return (
    <div>
      <PlainCard report={report} headline={false} />
      <ActionRow report={report} onReport={onReport} helper={helper} home={home} />
      {report.unchecked && (
        <Card className="mt-3" aria-label="What Unmask couldn’t check">
          <div className="text-[10px] font-semibold uppercase tracking-wider text-[var(--text-3)]">Not checked</div>
          <ul className="mt-1 list-disc space-y-0.5 pl-4 text-xs text-[var(--text-2)]">
            {report.unchecked.map((u) => (
              <li key={u}>{u}</li>
            ))}
          </ul>
        </Card>
      )}
      {report.attachedEmails?.map((a) => (
        <Card key={a.filename + a.report.email.subject} className="mt-3" aria-label="Attached email">
          <div className="text-[10px] font-semibold uppercase tracking-wider text-[var(--text-3)]">Attached email: {verdictLabel(a.report)}</div>
          <p className="mt-1 text-xs font-medium">{a.report.email.subject || a.filename}</p>
          {a.report.email.from && <p className="break-all font-mono text-[11px] text-[var(--text-2)]">{a.report.email.from.address}</p>}
          <ul className="mt-1 list-disc space-y-0.5 pl-4 text-xs text-[var(--text-2)]">
            {plainSummary(a.report).reasons.map((x) => (
              <li key={x}>{x}</li>
            ))}
          </ul>
        </Card>
      ))}
      <PayeeConfirm key={report.email.messageId ?? report.email.subject} report={report} />
      {!simple && (red.length > 0 || report.verdict !== 'clear' ? <div className="mt-3">{technical}</div> : (
        <details className="mt-3">
          <summary className="cursor-pointer select-none rounded-lg px-1 py-1.5 text-xs font-medium text-[var(--accent)] hover:bg-[var(--accent-soft)]">Show what was checked</summary>
          <div className="mt-2">{technical}</div>
        </details>
      ))}
      <ShareCard report={report} />
      {!simple && (
        <details className="mt-3">
          <summary className="cursor-pointer select-none rounded-lg px-1 py-1.5 text-xs font-medium text-[var(--accent)] hover:bg-[var(--accent-soft)]">Report to others, or export</summary>
          {!privateReports && <RadarReport report={report} />}
          {exportCard}
        </details>
      )}
      <FeedbackCard report={report} copyOnly={privateReports} />
    </div>
  );
}
