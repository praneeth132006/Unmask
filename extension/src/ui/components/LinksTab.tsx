import { useEffect, useState } from 'react';
import type { Finding, LinkInfo, Report } from '../../core/types';
import { serviceOff, type Settings } from '../../lib/settings';
import { landingFindings } from '../../analyzers/landing';
import { personalPart, withoutPersonalPart } from '../../lib/personalLink';
import { hasTracePermission, requestTracePermission, traceBuiltinFromPanel, traceRedirects, type TraceResult } from '../../integrations/trace';
import { fetchScreenshot, scanUrl, urlscanFindings, UrlscanPending, type UrlscanResult } from '../../integrations/urlscan';
import { lookupUrl, scanUrlNow, vtFindings, type VtResult } from '../../integrations/virustotal';
import { ABUSE_CH_ORIGINS, PHISHTANK_ORIGINS, ensureOrigins, intelFindings, lookupPhishTank, lookupUrlhaus, type IntelHit } from '../../integrations/intel';
import { Button, Card, CopyButton, ErrorText, Label, Mono, Pill, Spinner, type Async } from './ui';
import { Icon } from './Icon';
import { ServiceSetup, type Service } from './ServiceSetup';

interface LinkState {
  trace?: Async<TraceResult>;
  urlscan?: Async<UrlscanResult>;
  vt?: Async<VtResult>;
  lists?: Async<{ hits: IntelHit[]; errors: string[] }>;
}

type Action = 'trace' | 'urlscan' | 'vt';
const NEEDS: Record<Action, { service: Service; field: keyof Settings }> = {
  trace: { service: 'backend', field: 'backendUrl' },
  urlscan: { service: 'urlscan', field: 'urlscanApiKey' },
  vt: { service: 'virustotal', field: 'vtApiKey' },
};

function errMsg(e: unknown) {
  return e instanceof Error ? e.message : String(e);
}

export interface LinkTabProps {
  report: Report;
  settings: Settings;
  onSettingsChange: (s: Settings) => void;
  onFindings: (f: Finding[]) => void;
  /** Where a link led, so reports and exports include the final page. */
  onTraced?: (from: string, urls: string[]) => void;
  /** Index of the link to scroll to and flash, set when the user clicks a finding. */
  focusIndex?: number | null;
  onHoverLink?: (link: LinkInfo | null) => void;
}

function LinkCard({
  link,
  index,
  settings,
  onSettingsChange,
  onFindings,
  onTraced,
  focused,
  onHover,
}: {
  link: LinkInfo;
  index: number;
  settings: Settings;
  onSettingsChange: (s: Settings) => void;
  onFindings: (f: Finding[]) => void;
  /** Where a link led, so reports and exports include the final page. */
  onTraced?: (from: string, urls: string[]) => void;
  focused: boolean;
  onHover?: (link: LinkInfo | null) => void;
}) {
  const [state, setState] = useState<LinkState>({});
  const [setup, setSetup] = useState<Action | null>(null);
  const [askTrace, setAskTrace] = useState<string | null>(null);
  /** Asked before a visit that would tell the sender who is looking. */
  const [askPersonal, setAskPersonal] = useState<'trace' | 'urlscan' | null>(null);
  const [confirmVt, setConfirmVt] = useState(false);
  const [abuseSetup, setAbuseSetup] = useState(false);
  /** A scan that is still running on urlscan.io: show its report link instead of an error. */
  const [urlscanPending, setUrlscanPending] = useState<string | null>(null);
  const set = (patch: LinkState) => setState((s) => ({ ...s, ...patch }));
  const target = link.resolved;
  const worst = link.flags[0]?.severity;
  const risky = worst === 'critical' || worst === 'high';
  const canScan = /^https?:/i.test(target);
  // Bold the real host so it stands out from long paths and query strings.
  const hostAt = link.host ? target.toLowerCase().indexOf(link.host) : -1;

  const report = (findings: Finding[]) => onFindings(findings.map((f) => ({ ...f, target: { kind: 'links', indexes: [index] } as const })));

  const scanNow = async () => {
    set({ vt: { status: 'loading', message: 'Sending the link to VirusTotal…' } });
    try {
      const value = await scanUrlNow(settings.vtApiKey, target, (message) => set({ vt: { status: 'loading', message } }));
      set({ vt: { status: 'done', value } });
      report(vtFindings(`vt-url-${index}`, link.host || 'this link', value, 'links'));
    } catch (e) {
      set({ vt: { status: 'error', error: errMsg(e) } });
    }
  };

  /** PhishTank needs no key; URLhaus needs a free abuse.ch key. Only the link is sent. */
  const checkLists = async (s: Settings = settings) => {
    // Without a key, show how to get the free abuse.ch one right away, as VirusTotal does.
    if (!s.abuseChKey) setAbuseSetup(true);
    const origins = s.abuseChKey ? [...PHISHTANK_ORIGINS, ...ABUSE_CH_ORIGINS] : PHISHTANK_ORIGINS;
    if (!(await ensureOrigins(origins))) return set({ lists: { status: 'error', error: 'Permission not granted. Unmask needs it to ask PhishTank and URLhaus about the link.' } });
    set({ lists: { status: 'loading', message: 'Asking PhishTank' + (s.abuseChKey ? ' and URLhaus' : '') + '…' } });
    const hits: IntelHit[] = [];
    const errors: string[] = [];
    try { hits.push(await lookupPhishTank(target)); } catch (e) { errors.push(errMsg(e)); }
    if (s.abuseChKey) {
      try { hits.push(await lookupUrlhaus(s.abuseChKey, target)); } catch (e) { errors.push(errMsg(e)); }
    }
    set({ lists: { status: 'done', value: { hits, errors } } });
    report(hits.flatMap((h) => intelFindings(`feed-${index}-${h.source}`, link.host || 'this link', h, 'links')).filter((f) => f.points > 0));
  };

  const doTrace = async (s: Settings, url: string) => {
    set({ trace: { status: 'loading' } });
    try {
      const value = s.traceMode === 'server' ? await traceRedirects(s.backendUrl, url) : await traceBuiltinFromPanel(url);
      set({ trace: { status: 'done', value } });
      onTraced?.(link.resolved, [...new Set([...value.hops.map((h) => h.url), value.finalUrl])].filter((u) => u && u !== target));
      report(landingFindings(index, value.landing));
    } catch (e) {
      set({ trace: { status: 'error', error: errMsg(e) } });
    }
  };

  /** Called straight from the click so Chrome can show its permission prompt. */
  const allowAndTrace = async () => {
    const url = askTrace ?? target;
    const granted = await requestTracePermission();
    setAskTrace(null);
    if (granted) void doTrace(settings, url);
    else set({ trace: { status: 'error', error: 'Permission not granted. Tracing needs it to contact the link’s website in the background. You can still use Sandbox scan.' } });
  };

  const run = async (action: Action, s: Settings = settings, url?: string) => {
    if (!url && action !== 'vt' && personalPart(target)) return setAskPersonal(action);
    url ??= target;
    setAskPersonal(null);
    if (action === 'trace' && s.traceMode !== 'server') {
      setSetup(null);
      if (await hasTracePermission()) void doTrace(s, url);
      else setAskTrace(url);
      return;
    }
    if (!s[NEEDS[action].field]) {
      setSetup(action);
      return;
    }
    setSetup(null);
    if (action === 'trace') {
      void doTrace(s, url);
    } else if (action === 'urlscan') {
      setUrlscanPending(null);
      set({ urlscan: { status: 'loading', message: 'Submitting…' } });
      try {
        const value = await scanUrl(s.urlscanApiKey, url, (message) => set({ urlscan: { status: 'loading', message } }));
        set({ urlscan: { status: 'done', value } });
        if (value.finalUrl && value.finalUrl !== target) onTraced?.(link.resolved, [value.finalUrl]);
        report(urlscanFindings(`urlscan-${index}`, value));
      } catch (e) {
        if (e instanceof UrlscanPending) setUrlscanPending(e.reportUrl);
        set({ urlscan: { status: 'error', error: errMsg(e) } });
      }
    } else {
      set({ vt: { status: 'loading' } });
      try {
        const value = await lookupUrl(s.vtApiKey, target);
        set({ vt: { status: 'done', value } });
        report(vtFindings(`vt-url-${index}`, link.host || 'this link', value, 'links').filter((f) => f.points > 0));
      } catch (e) {
        set({ vt: { status: 'error', error: errMsg(e) } });
      }
    }
  };

  return (
    <Card
      id={`unmask-link-${index}`}
      className={`${risky ? 'border-l-[3px] !border-l-[var(--bad)]' : ''} ${focused ? 'unmask-flash' : ''}`}
      onMouseEnter={() => onHover?.(link)}
      onMouseLeave={() => onHover?.(null)}
    >
      {link.origin ? (
        <>
          <Label>Found in</Label>
          <div className="mt-0.5 break-words text-[13px] font-medium">
            {link.source === 'qr' ? <Icon name="qr" className="mr-1 inline h-3.5 w-3.5 align-[-2px]" /> : <Icon name="file" className="mr-1 inline h-3.5 w-3.5 align-[-2px]" />}
            {link.origin}
          </div>
        </>
      ) : (
        <>
          <Label>Shows</Label>
          <div className="mt-0.5 break-words text-[13px] font-medium">{link.text || <span className="italic text-[var(--text-3)]">(no text: image or empty link)</span>}</div>
        </>
      )}

      <div className="mt-2.5 flex items-center justify-between">
        <Label>Really goes to</Label>
        <CopyButton value={target} />
      </div>
      <Mono className="mt-0.5 block leading-relaxed">
        {hostAt >= 0 ? (
          <>
            {target.slice(0, hostAt)}
            <strong className="font-semibold text-[var(--text)]">{target.slice(hostAt, hostAt + link.host.length)}</strong>
            {target.slice(hostAt + link.host.length)}
          </>
        ) : (
          target
        )}
      </Mono>
      {link.unwrappedVia.length > 0 && <div className="mt-1 text-[11px] text-[var(--text-3)]">Unwrapped from: {link.unwrappedVia.join(' → ')}</div>}

      {link.flags.length > 0 && (
        <div className="mt-2 flex flex-wrap gap-1">
          {link.flags.map((f) => (
            <Pill key={f.id} severity={f.severity}>
              {f.label}
            </Pill>
          ))}
        </div>
      )}

      {canScan && (
        <div className="mt-3 flex flex-wrap gap-1.5">
          {!serviceOff(settings, 'urlscan') && <Button onClick={() => void run('urlscan')} disabled={state.urlscan?.status === 'loading'} title="Open the link in urlscan.io's sandbox browser and take a screenshot">
            {state.urlscan?.status === 'loading' ? <Spinner /> : <Icon name="eye" className="h-3.5 w-3.5" />} Sandbox scan
          </Button>}
          {!serviceOff(settings, 'virustotal') && <Button onClick={() => void run('vt')} disabled={state.vt?.status === 'loading'} title="Look up this URL on VirusTotal">
            {state.vt?.status === 'loading' ? <Spinner /> : <Icon name="shield" className="h-3.5 w-3.5" />} VirusTotal
          </Button>}
          {!serviceOff(settings, 'phishtank') && <Button onClick={() => void checkLists()} disabled={state.lists?.status === 'loading'} title="Look the link up on PhishTank (and URLhaus with a free abuse.ch key). Only the link is sent.">
            {state.lists?.status === 'loading' ? <Spinner /> : <Icon name="flag" className="h-3.5 w-3.5" />} Phishing lists
          </Button>}
          {!serviceOff(settings, 'trace') && <Button onClick={() => void run('trace')} disabled={state.trace?.status === 'loading'} title="Follow the link's redirects without opening it">
            {state.trace?.status === 'loading' ? <Spinner /> : <Icon name="chevron" className="h-3.5 w-3.5" />} Trace redirects
          </Button>}
        </div>
      )}

      {askPersonal && (
        <div className="mt-3 rounded-xl border border-[var(--warn-border)] bg-[var(--warn-soft)] p-3 text-xs" role="group" aria-label="This link points at you">
          <p className="font-semibold text-[var(--text)]">{personalPart(target) === 'address' ? 'This link contains an email address.' : 'This link contains a code that may stand for you.'}</p>
          <p className="mt-1 text-[var(--text-2)]">Visiting it, even from a scanner, can tell the sender that you read their email. Without the {personalPart(target) === 'address' ? 'address' : 'code'} they learn nothing, but the link may lead somewhere else.</p>
          <div className="mt-2.5 flex flex-wrap gap-1.5">
            <Button variant="primary" onClick={() => void run(askPersonal, settings, withoutPersonalPart(target))}>{askPersonal === 'trace' ? 'Trace' : 'Scan'} without it</Button>
            <Button onClick={() => void run(askPersonal, settings, target)}>Use the full link</Button>
            <Button variant="ghost" onClick={() => setAskPersonal(null)}>Cancel</Button>
          </div>
        </div>
      )}

      {askTrace && (
        <div className="mt-3 rounded-xl border border-[var(--accent-border)] bg-[var(--accent-soft)] p-3 text-xs">
          <div className="flex items-start justify-between gap-2">
            <div className="text-[13px] font-semibold text-[var(--text)]">Trace redirects inside Unmask</div>
            <button type="button" onClick={() => setAskTrace(null)} className="rounded p-0.5 text-[var(--text-3)] hover:text-[var(--text)]" aria-label="Close">
              <Icon name="close" className="h-3.5 w-3.5" />
            </button>
          </div>
          <ul className="mt-1.5 list-disc space-y-1 pl-4 text-[var(--text-2)]">
            <li>Unmask follows the link in the background: nothing opens in a tab, no page code runs, and no cookies or logins are sent.</li>
            <li>The link’s website will see your IP address, as with any visit. With <strong>Sandbox scan</strong> it sees urlscan.io’s address instead.</li>
            <li>Chrome will ask once for permission to contact websites in the background.</li>
          </ul>
          <Button variant="primary" className="mt-2.5" onClick={() => void allowAndTrace()}>
            Allow and trace
          </Button>
        </div>
      )}

      {setup && (
        <div className="mt-3">
          <ServiceSetup
            compact
            service={NEEDS[setup].service}
            settings={settings}
            onCancel={() => setSetup(null)}
            onSaved={(s) => {
              onSettingsChange(s);
              void run(setup, s);
            }}
          />
        </div>
      )}

      {state.lists?.status === 'error' && <ErrorText>{state.lists.error}</ErrorText>}
      {state.lists?.status === 'done' && (
        <div className="mt-2.5 space-y-1.5 rounded-lg bg-[var(--surface-2)] p-2.5 text-[11px]">
          {state.lists.value.hits.map((h) => (
            <div key={h.source} className="flex items-start justify-between gap-2">
              <span className={h.verdict === 'malicious' ? 'font-semibold text-[var(--bad)]' : h.verdict === 'suspicious' ? 'text-[var(--warn)]' : 'text-[var(--text-2)]'}>{h.summary}</span>
              <a className="shrink-0 font-medium text-[var(--accent)] hover:underline" href={h.permalink} target="_blank" rel="noreferrer">
                Report
              </a>
            </div>
          ))}
          {state.lists.value.errors.map((m) => (
            <div key={m} className="text-[var(--bad)]">{m}</div>
          ))}
          {!settings.abuseChKey && !abuseSetup && (
            <button type="button" className="text-[var(--accent)] hover:underline" onClick={() => setAbuseSetup(true)}>
              Also check URLhaus (free abuse.ch key)
            </button>
          )}
        </div>
      )}
      {abuseSetup && (
        <div className="mt-3">
          <ServiceSetup compact service="abusech" settings={settings} onCancel={() => setAbuseSetup(false)} onSaved={(s) => { onSettingsChange(s); setAbuseSetup(false); void checkLists(s); }} />
        </div>
      )}
      {state.trace?.status === 'error' && <ErrorText>{state.trace.error}</ErrorText>}
      {state.trace?.status === 'done' && (
        <div className="mt-2.5 rounded-lg bg-[var(--surface-2)] p-2.5">
          <div className="mb-1 text-[11px] font-semibold text-[var(--text-2)]">
            Redirect chain ({state.trace.value.hops.length} step{state.trace.value.hops.length === 1 ? '' : 's'})
          </div>
          <ol className="space-y-1">
            {state.trace.value.hops.map((h, i) => (
              <li key={i} className="flex gap-1.5 text-[11px]">
                <span className="w-9 shrink-0 font-mono text-[var(--text-3)]">{h.status || '—'}</span>
                <Mono>{h.url}</Mono>
              </li>
            ))}
          </ol>
          {state.trace.value.error && <ErrorText>{state.trace.value.error}</ErrorText>}
          {state.trace.value.truncated && <p className="mt-1 text-[11px] text-[var(--warn)]">Stopped after too many redirects.</p>}
          {landingFindings(index, state.trace.value.landing).map((f) => (
            <p key={f.id} className={`mt-1.5 text-[11px] font-semibold ${f.severity === 'low' ? 'text-[var(--text-2)]' : 'text-[var(--bad)]'}`}>
              {f.title}
            </p>
          ))}
        </div>
      )}

      {state.urlscan?.status === 'loading' && <p className="mt-1.5 text-[11px] text-[var(--text-3)]">{state.urlscan.message}</p>}
      {state.urlscan?.status === 'error' &&
        (urlscanPending ? (
          <p className="mt-1.5 text-[11px] text-[var(--text-2)]">
            urlscan.io is still scanning this link.{' '}
            <a className="font-medium text-[var(--accent)] hover:underline" href={urlscanPending} target="_blank" rel="noreferrer">
              Open its report
            </a>{' '}
            in a minute, or press Sandbox scan again.
          </p>
        ) : (
          <ErrorText>{state.urlscan.error}</ErrorText>
        ))}
      {state.urlscan?.status === 'done' && (
        <div className="mt-2.5 rounded-lg bg-[var(--surface-2)] p-2.5">
          <div className="flex items-center justify-between">
            <Pill severity={state.urlscan.value.malicious ? 'critical' : 'info'}>{state.urlscan.value.malicious ? 'Malicious' : 'No verdict from urlscan'}</Pill>
            <a className="inline-flex items-center gap-1 text-[11px] font-medium text-[var(--accent)] hover:underline" href={state.urlscan.value.reportUrl} target="_blank" rel="noreferrer">
              Full report <Icon name="external" className="h-3 w-3" />
            </a>
          </div>
          <div className="mt-1.5 text-[11px] text-[var(--text-2)]">
            Lands on: <Mono>{state.urlscan.value.finalUrl ?? 'unknown'}</Mono>
          </div>
          {state.urlscan.value.title && <div className="text-[11px] text-[var(--text-2)]">Page title: {state.urlscan.value.title}</div>}
          {state.urlscan.value.brands.length > 0 && <div className="text-[11px] font-medium text-[var(--bad)]">Pretends to be: {state.urlscan.value.brands.join(', ')}</div>}
          <PrivateScreenshot apiKey={settings.urlscanApiKey} result={state.urlscan.value} />
        </div>
      )}

      {state.vt?.status === 'loading' && state.vt.message && <p className="mt-1.5 text-[11px] text-[var(--text-3)]">{state.vt.message}</p>}
      {state.vt?.status === 'error' && <ErrorText>{state.vt.error}</ErrorText>}
      {state.vt?.status === 'done' && state.vt.value.found && state.vt.value.stats && (
        <div className="mt-2.5 flex items-center justify-between gap-2 rounded-lg bg-[var(--surface-2)] px-2.5 py-2 text-[11px]">
          {(() => {
            const st = state.vt.value.stats;
            const bad = st.malicious + st.suspicious;
            const total = bad + st.harmless + st.undetected;
            return (
              <span className={bad ? 'font-semibold text-[var(--bad)]' : 'text-[var(--good)]'}>
                {bad ? `${bad} of ${total} security vendors flag this link` : `None of ${total} security vendors flag this link`}
              </span>
            );
          })()}
          <a className="shrink-0 font-medium text-[var(--accent)] hover:underline" href={state.vt.value.permalink} target="_blank" rel="noreferrer">
            Report
          </a>
        </div>
      )}
      {state.vt?.status === 'done' && !state.vt.value.found && (
        <div className="mt-2.5 rounded-lg bg-[var(--surface-2)] p-2.5 text-[11px] text-[var(--text-2)]">
          <p>
            <strong className="text-[var(--text)]">VirusTotal has never seen this link.</strong> New phishing links are often unknown, so this isn’t a clean result.
          </p>
          {confirmVt ? (
            <div className="mt-2 rounded-lg border border-[var(--warn)] bg-[var(--warn-soft)] p-2 text-[var(--text)]">
              <p className="font-semibold">Send this link to VirusTotal?</p>
              <p className="mt-1 text-[var(--text-2)]">
                <strong className="text-[var(--text)]">The link becomes visible to VirusTotal’s customers</strong>, including any address, name or token inside it. Unmask’s other checks never publish anything; this one does. Use the private Sandbox scan instead if the link may be personal.
              </p>
              <div className="mt-2 flex gap-1.5">
                <Button variant="danger" onClick={() => { setConfirmVt(false); void scanNow(); }}>
                  Send to VirusTotal
                </Button>
                <Button variant="ghost" onClick={() => setConfirmVt(false)}>
                  Cancel
                </Button>
              </div>
            </div>
          ) : (
            <Button variant="primary" className="mt-2" onClick={() => setConfirmVt(true)}>
              <Icon name="shield" className="h-3.5 w-3.5" /> Scan it now
            </Button>
          )}
          <p className="mt-1.5 text-[var(--text-3)]">Sends this link to VirusTotal for a fresh scan by 70+ vendors (about 30–60 seconds).{link.unwrappedVia.length === 0 && /click|track|email\./i.test(link.host) ? ' Tip: this looks like a tracking link; Trace redirects first to scan the real destination.' : ''}</p>
        </div>
      )}
    </Card>
  );
}

export function LinksTab({ report, settings, onSettingsChange, onFindings, onTraced, focusIndex, onHoverLink }: LinkTabProps) {
  const [showAll, setShowAll] = useState(false);
  const flagged = report.links.filter((l) => l.flags.length);
  const clean = report.links.filter((l) => !l.flags.length);
  const focusHidden = focusIndex != null && !flagged.includes(report.links[focusIndex]!);
  const shown = showAll || focusHidden ? [...flagged, ...clean] : flagged.length ? flagged : clean.slice(0, 10);

  if (!report.links.length) return <p className="text-sm text-[var(--text-2)]">This email contains no links.</p>;
  return (
    <div className="space-y-2.5">
      <p className="text-xs text-[var(--text-2)]">
        <strong className="text-[var(--text)]">{report.links.length}</strong> link{report.links.length === 1 ? '' : 's'}, <strong className={flagged.length ? 'text-[var(--bad)]' : 'text-[var(--text)]'}>{flagged.length}</strong> with warnings.
        Hover a link to find it in the email. Nothing here opens the link in your browser.
      </p>
      {shown.map((link) => {
        const index = report.links.indexOf(link);
        return (
          <LinkCard
            key={index}
            index={index}
            link={link}
            settings={settings}
            onSettingsChange={onSettingsChange}
            onFindings={onFindings}
            onTraced={onTraced}
            focused={focusIndex === index}
            onHover={onHoverLink}
          />
        );
      })}
      {shown.length < report.links.length && (
        <Button variant="ghost" className="w-full" onClick={() => setShowAll(true)}>
          Show the other {report.links.length - shown.length} links (no warnings)
        </Button>
      )}
    </div>
  );
}

/** A private scan's screenshot, fetched with your key; it isn't reachable without it. */
function PrivateScreenshot({ apiKey, result }: { apiKey: string; result: UrlscanResult }) {
  const [src, setSrc] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  useEffect(() => {
    let url: string | null = null;
    let alive = true;
    fetchScreenshot(apiKey, result.uuid)
      .then((blob) => {
        if (!alive) return;
        url = URL.createObjectURL(blob);
        setSrc(url);
      })
      .catch((e: unknown) => alive && setError(e instanceof Error ? e.message : String(e)));
    return () => {
      alive = false;
      if (url) URL.revokeObjectURL(url);
    };
  }, [apiKey, result.uuid]);
  if (error) return <p className="mt-2 text-[11px] text-[var(--text-3)]">Screenshot unavailable: {error} It is on the full report.</p>;
  if (!src) return <p className="mt-2 text-[11px] text-[var(--text-3)]">Loading the screenshot…</p>;
  return (
    <>
      <img src={src} alt="Screenshot of the page taken by urlscan.io" className="mt-2 w-full rounded-md border border-[var(--border)]" />
      <a className="mt-1 inline-flex items-center gap-1 text-[11px] font-medium text-[var(--accent)] hover:underline" href={src} download={`unmask-landing-page-${result.domain ?? result.uuid}.png`}>
        <Icon name="download" className="h-3 w-3" /> Save screenshot
      </a>
      <p className="text-[10px] text-[var(--text-3)]">Private scan: only your urlscan.io key can see this report and screenshot.</p>
    </>
  );
}
