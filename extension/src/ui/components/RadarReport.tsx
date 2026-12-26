import { browser } from 'wxt/browser';
import { useEffect, useState } from 'react';
import { claimedBrand } from '../../core/plain';
import { hypotheses } from '../../core/assessment';
import type { Report } from '../../core/types';
import { radarShareable, type RadarIndicator } from '../../analyzers/radar';
import { Button } from './ui';
import { Icon } from './Icon';

const REPO = 'https://github.com/praneeth132006/Unmask';

/** The public GitHub issue that carries the fingerprints: the text is fixed, so nothing else can slip in. */
export function radarIssueUrl(indicators: RadarIndicator[], brand: string | null, version: string): string {
  const payload = JSON.stringify({ v: 1, h: indicators.map((i) => i.hash), ...(brand ? { brand } : {}) });
  const body = [
    'Scam radar report from Unmask. This issue holds only fingerprints of the scam: no addresses, subject or text. Someone determined could work out which website or sender domain a fingerprint stands for.',
    '',
    '```radar',
    payload,
    '```',
    '',
    `Unmask ${version}. A maintainer looks at each report before it reaches other Unmask users.`,
  ].join('\n');
  const q = new URLSearchParams({ title: `[radar] ${brand ? `${brand} scam` : 'Scam'} fingerprints`, body });
  return `${REPO}/issues/new?${q.toString()}`;
}

/** "Warn other Unmask users": shares the scam's anonymous fingerprints, never the email. */
export function RadarReport({ report }: { report: Report }) {
  const [indicators, setIndicators] = useState<RadarIndicator[] | null>(null);
  const [sent, setSent] = useState(false);
  const known = report.findings.some((f) => f.id === 'scam-radar');
  useEffect(() => {
    if (report.verdict === 'clear') return;
    let live = true;
    void radarShareable(report).then((i) => live && setIndicators(i)).catch(() => live && setIndicators([]));
    return () => { live = false; };
  }, [report]);
  // A hacked mailbox belongs to a victim, who must not end up on a public list.
  if (report.verdict === 'clear' || !indicators?.length || hypotheses(report).some((h) => h.kind === 'account-takeover')) return null;
  const brand = claimedBrand(report);
  const version = (() => { try { return browser.runtime.getManifest().version; } catch { return ''; } })();
  return (
    <div className="mt-3 rounded-2xl border border-[var(--border)] bg-[var(--surface)] px-3 py-2.5 text-xs" data-testid="radar-report">
      <div className="flex flex-wrap items-center gap-x-3 gap-y-2">
        <p className="mr-auto flex items-center gap-1.5 font-medium text-[var(--text)]"><Icon name="shield" className="h-3.5 w-3.5 text-[var(--accent)]" /> {known ? 'Others reported this scam too' : 'Warn other Unmask users'}</p>
        <Button onClick={() => { window.open(radarIssueUrl(indicators, brand, version), '_blank', 'noopener'); setSent(true); }}>
          <Icon name="external" className="h-3.5 w-3.5" /> {known ? 'Add my report on GitHub' : 'Report on GitHub'}
        </Button>
      </div>
      <p className="mt-1.5 text-[var(--text-2)]">
        Shares {indicators.length} fingerprint{indicators.length === 1 ? '' : 's'}, never the email. Once a maintainer has checked it, everyone’s Unmask warns about this scam. Public, under your GitHub name.
      </p>
      <details className="mt-1.5 text-[var(--text-3)]">
        <summary className="cursor-pointer">What is shared</summary>
        <ul className="mt-1 space-y-0.5">
          {indicators.map((i) => (
            <li key={i.hash}><code className="text-[10px]">{i.hash}</code> <span>from {i.label} (shared as this code)</span></li>
          ))}
        </ul>
        <p className="mt-1">It opens a public GitHub issue with only these codes{brand ? ` and the brand name “${brand}”` : ''}. GitHub receives them as soon as the page opens; they become public when you press Submit, with your GitHub name as the reporter. The codes don’t show the names above, but someone determined could work out which website or sender domain a code stands for. They can’t work out who you are, or what the email said. If this scam was aimed only at you or your workplace, tell your IT team instead.</p>
      </details>
      {sent && <p className="mt-1.5 text-[var(--good)]" role="status">Opened on GitHub. Press Submit there to send it.</p>}
    </div>
  );
}
