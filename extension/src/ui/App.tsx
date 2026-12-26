import { AskHelperCard, WeeklyCard } from './components/FamilyCards';
import { RecapCard } from './components/RecapCard';
import { EXAMPLE_EMAIL } from '../demo/example';
import { AiCard } from './components/AiCard';
import { browser } from 'wxt/browser';
import { ErrorBoundary } from './ErrorBoundary';
import { PEEK_KEY, type InboxStatus, type PendingPeek } from '../lib/messages';
import { useCallback, useEffect, useLayoutEffect, useRef, useState, type DragEvent, type KeyboardEvent } from 'react';
import { analyzeRawEmail, withExtraFindings } from '../core/analyze';
import { analyzePasted, pastedKind } from '../core/pasted';
import { onProtectionChanged } from '../lib/protectionStore';
import type { MailHome } from '../lib/family';
import type { AttachmentInfo, Finding, LinkInfo, Report, TabId } from '../core/types';
import { domainAgeFindings, lookupDomainAge, type DomainAge } from '../integrations/rdap';
import { certFindings, lookupCerts, lookupMailRecords, mailRecordFindings, postureFindings, type DomainIntel } from '../integrations/domainIntel';
import { dkimVerifyFindings, verifyAll } from '../integrations/dkimVerify';
import { ipFindings, lookupIp } from '../integrations/ipIntel';
import { entryHop } from '../analyzers/received';
import { brandsMentionedIn, senderClaim } from '../analyzers/brands';
import { readDkimSignatures } from '../lib/dkim';
import { splitRawMessage } from '../lib/rawMessage';
import { SEVERITY_RANK } from '../core/score';
import { registrableDomain, sameOrg } from '../lib/domain';
import { loadHistory, rememberSender } from '../lib/historyStore';
import { loadProtection } from '../lib/protectionStore';
import { loadRadar } from '../lib/radarStore';
import { decodeImageInBrowser } from '../lib/imageDecode';
import { cachedLookup } from '../lib/lookupCache';
import { applyTheme, applyTextSize, DEFAULT_SETTINGS, loadSettings, onSettingsChanged, SAVE_FAILED, type Settings } from '../lib/settings';
import type { HighlightTarget } from '../lib/highlight';
import { brandOwningDomain, FREE_MAIL_DOMAINS } from '../analyzers/brands';
import { GmailFetchError, messageKey, useGmail } from './useGmail';
import { attachmentTarget, toFocus, toHighlight, type Focus } from './targets';
import { unwrapUrl } from '../analyzers/links';
import { Overview, VerdictCard } from './components/Overview';
import { SenderTab } from './components/SenderTab';
import { LinksTab } from './components/LinksTab';
import { DocumentsTab, documentsAvailable } from './components/DocumentsTab';
import { AttachmentsTab } from './components/AttachmentsTab';
import { BodyTab } from './components/BodyTab';
import { HeadersTab } from './components/HeadersTab';
import { PrivacyTab } from './components/PrivacyTab';
import { SettingsPanel } from './components/SettingsPanel';
import { ReportCard } from './components/ReportCard';
import { Button, CopyButton, Spinner, type Async } from './components/ui';
import { Icon } from './components/Icon';

/** peek: a Gmail message checked from the inbox list, not opened in Gmail. */
type Source = { kind: 'gmail'; key: string } | { kind: 'file'; name: string } | { kind: 'peek'; key: string; subject: string };

const MAX_EMAIL_BYTES = 40 * 1024 * 1024;
const GUIDE_URL = 'https://praneeth132006.github.io/Unmask/guide.html';

/** The five places in a report; some have a second page. */
const GROUPS: { id: TabId; label: string; pages: TabId[] }[] = [
  { id: 'overview', label: 'Summary', pages: ['overview'] },
  { id: 'sender', label: 'Sender', pages: ['sender', 'headers'] },
  { id: 'links', label: 'Links', pages: ['links'] },
  { id: 'attachments', label: 'Files', pages: ['attachments', 'documents'] },
  { id: 'body', label: 'Message', pages: ['body', 'privacy'] },
];

const TAB_LABEL: Record<TabId, string> = {
  overview: 'Summary',
  sender: 'Who sent it',
  links: 'Links',
  attachments: 'Files',
  documents: 'Inside documents',
  body: 'Text',
  headers: 'Headers',
  privacy: 'Trackers',
};

export function App() {
  const gmail = useGmail();
  const [settings, setSettings] = useState<Settings>(DEFAULT_SETTINGS);
  const [saveFailed, setSaveFailed] = useState(false);
  const [showSettings, setShowSettings] = useState(false);
  const [report, setReport] = useState<Report | null>(null);
  const [source, setSource] = useState<Source | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<{ message: string; details: string[] } | null>(null);
  const [tab, setTab] = useState<TabId>('overview');
  const [focus, setFocus] = useState<Focus | null>(null);
  const [domainAge, setDomainAge] = useState<Async<DomainAge>>({ status: 'idle' });
  const [intel, setIntel] = useState<Async<DomainIntel>>({ status: 'idle' });
  const [selectedKey, setSelectedKey] = useState<string | null>(null);
  const [pasting, setPasting] = useState(false);
  const [dragging, setDragging] = useState(false);
  const [expert, setExpert] = useState(false);
  const fileInput = useRef<HTMLInputElement>(null);
  const runId = useRef(0);
  const cache = useRef(new Map<string, { report: Report; raw: string | ArrayBuffer }>());
  /** Source of the email on screen, for the .eml download. */
  const [raw, setRaw] = useState<string | ArrayBuffer | null>(null);
  /** Where the user was on the Summary, so "Back" returns to the same finding. */
  const returnTo = useRef<{ scrollY: number; findingId: string | null }>({ scrollY: 0, findingId: null });

  useEffect(() => {
    void loadSettings().then(setSettings);
    const failed = () => setSaveFailed(true);
    window.addEventListener(SAVE_FAILED, failed);
    const off = onSettingsChanged(setSettings);
    return () => {
      off();
      window.removeEventListener(SAVE_FAILED, failed);
    };
  }, []);
  useEffect(() => applyTheme(settings.theme), [settings.theme]);
  useEffect(() => applyTextSize(settings.largeText), [settings.largeText]);

  /** Merge findings from online checks, ignoring results that arrive after the user moved on. */
  const addFindings = useCallback((run: number, findings: Finding[]) => {
    if (run !== runId.current || !findings.length) return;
    setReport((r) => (r ? withExtraFindings(r, findings) : r));
  }, []);

  const checkDomainAge = useCallback(
    async (r: Report, run: number) => {
      const domain = r.email.from ? registrableDomain(r.email.from.domain) : '';
      if (!domain) return;
      setDomainAge({ status: 'loading' });
      try {
        const age = await cachedLookup('age', domain, () => lookupDomainAge(domain), (a) => (a.ageDays !== null && a.ageDays !== undefined && a.ageDays < 90 ? 1 : 30));
        if (run !== runId.current) return;
        setDomainAge({ status: 'done', value: age });
        // Big providers and known brands are obviously old; don't clutter the report.
        if (!FREE_MAIL_DOMAINS.has(domain) && !brandOwningDomain(domain)) addFindings(run, domainAgeFindings(age, 'sender'));
      } catch (e) {
        if (run === runId.current) setDomainAge({ status: 'error', error: e instanceof Error ? e.message : String(e) });
      }
    },
    [addFindings],
  );

  /** Certificate history and mail records for the sender's domain and the riskiest link domains. */
  const checkIntel = useCallback(
    async (r: Report, run: number) => {
      const sender = r.email.from ? registrableDomain(r.email.from.domain) : '';
      const senderKnown = !sender || FREE_MAIL_DOMAINS.has(sender) || Boolean(brandOwningDomain(sender));
      const worst = (l: LinkInfo) => Math.max(0, ...l.flags.map((f) => SEVERITY_RANK[f.severity]));
      const linkDomains = [...new Set(
        [...r.links]
          .filter((l) => l.domain && /^https?:/i.test(l.resolved) && !sameOrg(l.domain, sender) && !brandOwningDomain(l.domain))
          .sort((a, b) => worst(b) - worst(a))
          .map((l) => l.domain),
      )].slice(0, 3);
      if (senderKnown && !linkDomains.length) return;
      setIntel({ status: 'loading' });
      const value: DomainIntel = {};
      const found: Finding[] = [];
      const jobs: Promise<void>[] = [];
      if (!senderKnown) {
        jobs.push(cachedLookup('certs', sender, () => lookupCerts(sender), () => 7).then((c) => { value.cert = c; found.push(...certFindings(c, 'sender')); }));
        jobs.push(cachedLookup('mail', sender, () => lookupMailRecords(sender), () => 7).then((m) => { value.mail = m; found.push(...mailRecordFindings(m), ...postureFindings(m, r.auth.dmarc)); }));
      }
      for (const d of linkDomains) jobs.push(cachedLookup('certs', d, () => lookupCerts(d), () => 7).then((c) => void found.push(...certFindings(c, 'link'))));
      const results = await Promise.allSettled(jobs);
      if (run !== runId.current) return;
      const failed = results.filter((x): x is PromiseRejectedResult => x.status === 'rejected');
      if (failed.length === results.length) setIntel({ status: 'error', error: failed[0]!.reason instanceof Error ? failed[0]!.reason.message : String(failed[0]!.reason) });
      else setIntel({ status: 'done', value });
      addFindings(run, found);
    },
    [addFindings],
  );

  /** Verify DKIM signatures with the signers' public keys (only the key's DNS name is looked up). */
  const checkDkim = useCallback(async (source: string | ArrayBuffer, run: number) => {
    const msg = splitRawMessage(source);
    const sigs = await readDkimSignatures(msg);
    if (!sigs.length) return;
    const results = await verifyAll(msg, sigs);
    if (run !== runId.current) return;
    setReport((r) => {
      if (!r) return r;
      const updated = withExtraFindings(r, dkimVerifyFindings(results, r.auth.dkimDomains, r.email.from?.domain ?? ''));
      return { ...updated, forensics: { ...r.forensics, dkim: results } };
    });
  }, []);

  /** Reverse DNS and network of the server that handed the email to your provider (sends that IP to dns.google). */
  const checkSenderIp = useCallback(async (r: Report, run: number) => {
    const ip = entryHop(r.forensics.hops)?.ip;
    if (!ip || entryHop(r.forensics.hops)?.privateIp) return;
    const info = await lookupIp(ip).catch(() => null);
    if (!info || run !== runId.current) return;
    const from = r.email.from;
    const claimsOrg = !!from && r.auth.dmarc !== 'pass' && brandsMentionedIn(senderClaim(from.name, from.domain)).length > 0;
    setReport((cur) => (cur ? { ...withExtraFindings(cur, ipFindings(info, claimsOrg)), forensics: { ...cur.forensics, sender: info } } : cur));
  }, []);

  const analyze = useCallback(
    async (load: () => Promise<string | ArrayBuffer>, src: Source, cacheKey?: string) => {
      const run = ++runId.current;
      returnTo.current = { scrollY: 0, findingId: null };
      window.scrollTo({ top: 0 });
      setSource(src);
      setError(null);
      setDomainAge({ status: 'idle' });
      setIntel({ status: 'idle' });
      setTab('overview');
      setFocus(null);
      const cached = cacheKey ? cache.current.get(cacheKey) : undefined;
      if (cached) {
        setReport(cached.report);
        setRaw(cached.raw);
      } else {
        setLoading(true);
        setReport(null);
        setRaw(null);
      }
      try {
        // Emails opened from files may be samples from anywhere: compare them with the history, but never learn from them.
        // Read the settings again: the panel may have opened before they loaded, and a lookup that is off must stay off.
        const now = await loadSettings();
        const history = now.senderHistory ? await loadHistory() : undefined;
        const source = cached?.raw ?? (await load());
        const opts = { history, protection: await loadProtection(), radar: await loadRadar(), decodeImage: decodeImageInBrowser };
        const pasted = src.kind === 'file' && typeof source === 'string' && pastedKind(source) !== 'email';
        const r = cached?.report ?? (pasted ? await analyzePasted(source, opts) : await analyzeRawEmail(source, opts));
        if (run !== runId.current) return;
        if (cacheKey) cache.current.set(cacheKey, { report: r, raw: source });
        setRaw(source);
        if (now.senderHistory && !r.notChecked && src.kind !== 'file' && !cached) void rememberSender(r);
        setReport(r);
        if (r.notChecked) return;
        if (now.autoDomainAge) void checkDomainAge(r, run);
        if (now.domainIntel) {
          void checkIntel(r, run);
          void checkDkim(source, run);
        }
        if (now.ipIntel) void checkSenderIp(r, run);
      } catch (e) {
        if (run === runId.current) {
          setError({ message: e instanceof Error ? e.message : String(e), details: e instanceof GmailFetchError ? e.details : [] });
        }
      } finally {
        if (run === runId.current) setLoading(false);
      }
    },
    [checkDomainAge, checkIntel, checkDkim, checkSenderIp],
  );

  // Lookups finished since then belong to the email: coming back to it shows them again.
  useEffect(() => {
    if (report && raw !== null && source && source.kind !== 'file') cache.current.set(source.key, { report, raw });
  }, [report, raw, source]);

  // Trusting a sender or adding a contact changes the answer: check the email on screen again.
  const again = useRef<() => void>(() => {});
  again.current = () => {
    cache.current.clear();
    if (raw !== null && source) void analyze(async () => raw, source, source.kind === 'file' ? undefined : source.key);
  };
  useEffect(() => onProtectionChanged(() => again.current()), []);

  // "Read it safely" from a Peek card in Gmail: show that message without it being opened there.
  const gmailTabId = gmail.tabId;
  const gmailFetch = gmail.fetchRaw;
  useEffect(() => {
    const session = (browser.storage as unknown as { session?: { get(k: string): Promise<Record<string, unknown>>; remove(k: string): Promise<void> } }).session;
    if (!session || gmailTabId === null) return;
    const take = async () => {
      const peek = (await session.get(PEEK_KEY))[PEEK_KEY] as PendingPeek | undefined;
      if (!peek || peek.tabId !== gmailTabId || Date.now() - peek.at > 120_000) return;
      await session.remove(PEEK_KEY);
      const key = peek.ref.permId ?? peek.ref.legacyId ?? 'peek';
      setShowSettings(false);
      void analyze(() => gmailFetch(peek.ref), { kind: 'peek', key, subject: peek.ref.subject }, key);
    };
    void take();
    const onChange = (changes: Record<string, unknown>, area: string) => {
      if (area === 'session' && changes[PEEK_KEY]) void take();
    };
    browser.storage.onChanged.addListener(onChange);
    return () => browser.storage.onChanged.removeListener(onChange);
  }, [gmailTabId, gmailFetch, analyze]);

  // Follow the email that is open in Gmail.
  const messages = gmail.state?.messages ?? [];
  /** The peeked email is now open in Gmail itself, so its images have loaded there. */
  const openedSincePeek = source?.kind === 'peek' && messages.some((m) => m.permId === source.key || m.legacyId === source.key || (m.subject !== '' && m.subject === source.subject));
  useEffect(() => {
    if (source?.kind === 'file' || source?.kind === 'peek') return;
    const keys = messages.map(messageKey);
    const key = selectedKey && keys.includes(selectedKey) ? selectedKey : (keys[keys.length - 1] ?? null);
    if (!key) {
      if (source?.kind === 'gmail') {
        runId.current++; // drop any analysis still in flight for the email that was closed
        setSource(null);
        setReport(null);
        setError(null);
        setLoading(false);
      }
      return;
    }
    if (source?.kind === 'gmail' && source.key === key) return;
    const msg = messages.find((m) => messageKey(m) === key)!;
    void analyze(() => gmail.fetchRaw(msg), { kind: 'gmail', key }, key);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [JSON.stringify(messages), selectedKey, source]);

  // ---- Highlighting in Gmail -------------------------------------------------
  const currentMessage = source?.kind === 'gmail' ? messages.find((m) => messageKey(m) === source.key) : undefined;
  const canHighlight = Boolean(currentMessage);
  // Refs keep `highlight` stable, so unrelated re-renders don't wipe an outline the user is hovering.
  const messageRef = useRef(currentMessage);
  messageRef.current = currentMessage;
  // Online checks can change the verdict after the banner was drawn: tell the mail page.
  const sendReport = gmail.sendReport;
  useEffect(() => {
    if (report && messageRef.current) sendReport(messageRef.current, report);
  }, [report, sendReport]);
  const gmailHighlight = gmail.highlight;
  const highlight = useCallback(
    (target: HighlightTarget | null) => {
      if (messageRef.current) gmailHighlight(messageRef.current, target);
    },
    [gmailHighlight],
  );
  // Clear any outline when the panel changes email or tab.
  useEffect(() => () => highlight(null), [highlight, tab, report?.email.messageId]);

  const onHoverFinding = (f: Finding | null) => highlight(f && report ? toHighlight(f.target, report) : null);
  // Links found inside a file or QR code have no element in the body: outline the attachment instead.
  const onHoverLink = (l: LinkInfo | null) =>
    highlight(!l || !report ? null : l.origin ? attachmentTarget(report, l.origin.replace(/^QR code in /, '').replace(/^image in /, '')) : { kind: 'links', hrefs: [l.href] });
  /** A URL from the plain-text part: outline every HTML link with the same address or the same real destination. */
  const onHoverUrl = (url: string | null) => {
    if (!url || !report) return highlight(null);
    const dest = unwrapUrl(url).url;
    const hrefs = [url, ...report.links.filter((l) => l.href === url || l.resolved === dest).map((l) => l.href)];
    highlight({ kind: 'links', hrefs: [...new Set(hrefs)] });
  };
  const onHoverAttachment = (a: AttachmentInfo | null) => highlight(a && report ? attachmentTarget(report, a) : null);

  // ---- Navigation --------------------------------------------------------------
  const openTab = (next: TabId, nextFocus: Focus | null = null, fromFinding: string | null = null) => {
    if (tab === 'overview') returnTo.current = { scrollY: window.scrollY, findingId: fromFinding };
    highlight(null);
    setFocus(nextFocus);
    setTab(next);
    if (!nextFocus) window.scrollTo({ top: 0 });
    // The tab bar is rebuilt around the new page; keep the keyboard on the tab that was chosen.
  };
  const onOpenFinding = (f: Finding) => {
    const fc = toFocus(f.target);
    if (fc) openTab(fc.tab, fc, f.id);
  };
  const backToSummary = () => {
    setFocus(null);
    setTab('overview');
  };

  // After switching tabs: scroll to the focused item, or back to where the user was on the Summary.
  useLayoutEffect(() => {
    if (tab === 'overview') {
      const { scrollY, findingId } = returnTo.current;
      const el = findingId ? document.getElementById(`finding-${findingId}`) : null;
      if (el) {
        el.scrollIntoView({ block: 'center' });
        el.classList.add('unmask-flash');
        setTimeout(() => el.classList.remove('unmask-flash'), 1400);
      } else {
        window.scrollTo({ top: scrollY });
      }
      return;
    }
    const id = focus?.linkIndex != null ? `unmask-link-${focus.linkIndex}` : focus?.sha256 ? `unmask-att-${focus.sha256.slice(0, 12)}` : null;
    if (id) requestAnimationFrame(() => document.getElementById(id)?.scrollIntoView({ block: 'center', behavior: 'smooth' }));
  }, [tab, focus]);

  const retry = () => {
    if (source?.kind !== 'gmail') return;
    const msg = messages.find((m) => messageKey(m) === source.key);
    if (msg) void analyze(() => gmail.fetchRaw(msg), { kind: 'gmail', key: source.key }, undefined);
  };

  const openFile = (file: File) => {
    setShowSettings(false);
    setPasting(false);
    void analyze(async () => {
      // Very large inputs would freeze the panel; real emails are far smaller (Gmail's limit is 25 MB of attachments).
      if (file.size > MAX_EMAIL_BYTES) throw new Error(`This file is ${(file.size / 1024 / 1024).toFixed(0)} MB. Unmask analyzes emails up to ${MAX_EMAIL_BYTES / 1024 / 1024} MB.`);
      return file.arrayBuffer();
    }, { kind: 'file', name: file.name });
  };

  const backToGmail = () => {
    runId.current++;
    setSource(null);
    setReport(null);
    setError(null);
    setLoading(false);
  };

  const onDrop = (e: DragEvent) => {
    e.preventDefault();
    setDragging(false);
    const file = e.dataTransfer.files[0];
    if (file) openFile(file);
  };

  const tabs: { id: TabId; count?: number; alert?: boolean }[] = report
    ? [
        { id: 'overview' },
        { id: 'sender', alert: report.findings.some((f) => (f.category === 'sender' || f.category === 'auth') && (f.severity === 'high' || f.severity === 'critical')) },
        { id: 'links', count: report.links.length, alert: report.links.some((l) => l.flags.some((f) => f.severity === 'high' || f.severity === 'critical')) },
        { id: 'attachments', count: report.attachments.length, alert: report.attachments.some((a) => a.flags.some((f) => f.severity === 'high' || f.severity === 'critical')) },
        ...(documentsAvailable(report)
          ? [{ id: 'documents' as const, count: report.attachments.filter((a) => !a.inline && a.forensics).length || undefined, alert: report.attachments.some((a) => !a.inline && (a.flags.some((f) => f.severity === 'high' || f.severity === 'critical') || a.forensics?.anomalies.some((x) => x.severity === 'high' || x.severity === 'critical'))) }]
          : []),
        { id: 'body', alert: report.hidden.length > 0 },
        { id: 'privacy', count: report.trackers.pixels.length + report.trackers.trackedLinkCount },
        { id: 'headers' },
      ]
    : [];

  const homeOf = (): MailHome => (gmail.app === 'outlook' ? (gmail.origin ? { app: 'outlook', origin: gmail.origin } : null) : gmail.status === 'ready' ? { app: 'gmail', account: gmail.state?.accountIndex ?? '0' } : null);
  const helper = settings.familyMode ? { name: settings.helperName, email: settings.helperEmail, phone: settings.helperPhone } : undefined;
  const simple = settings.simpleMode && !expert;
  const groups = GROUPS.map((g) => ({ ...g, tabs: tabs.filter((t) => g.pages.includes(t.id)) })).filter((g) => g.tabs.length);
  const group = groups.find((g) => g.pages.includes(tab));
  /** Arrow keys move between tabs, as screen-reader users expect. */
  const onTabKey = (e: KeyboardEvent<HTMLElement>) => {
    if (!['ArrowLeft', 'ArrowRight', 'Home', 'End'].includes(e.key)) return;
    const all = Array.from(e.currentTarget.querySelectorAll<HTMLButtonElement>('[role="tab"]'));
    const at = all.indexOf(document.activeElement as HTMLButtonElement);
    if (at < 0) return;
    e.preventDefault();
    const next = e.key === 'Home' ? 0 : e.key === 'End' ? all.length - 1 : (at + (e.key === 'ArrowRight' ? 1 : -1) + all.length) % all.length;
    all[next]!.focus();
    all[next]!.click();
  };

  const onFindings = (findings: Finding[]) => addFindings(runId.current, findings);

  return (
    <div
      className="min-h-screen bg-[var(--bg)] text-[var(--text)]"
      onDragOver={(e) => {
        e.preventDefault();
        setDragging(true);
      }}
      onDragLeave={(e) => {
        // The pointer left the panel, not just moved between two things inside it.
        if (!(e.relatedTarget instanceof Node) || !e.currentTarget.contains(e.relatedTarget)) setDragging(false);
      }}
      onDrop={onDrop}
    >
      <header className="sticky top-0 z-20 border-b border-[var(--border)] bg-[var(--surface)]/90 backdrop-blur">
        <div className="flex items-center justify-between px-3 py-2">
          <button type="button" className="flex items-center gap-2" onClick={() => { setShowSettings(false); setPasting(false); backToSummary(); }} title="Unmask">
            <img src="/icon/48.png" alt="" className="h-6 w-6" />
            <span className="text-sm font-semibold tracking-tight">Unmask</span>
          </button>
          <div className="flex items-center gap-0.5">
            <input
              ref={fileInput}
              type="file"
              accept=".eml,message/rfc822,.txt"
              className="hidden"
              tabIndex={-1}
              aria-hidden="true"
              onChange={(e) => {
                const f = e.target.files?.[0];
                if (f) openFile(f);
                e.target.value = '';
              }}
            />
            <Button variant="ghost" className="!px-2" onClick={() => { setShowSettings(false); setPasting(true); }}>
              <Icon name="paste" className="h-3.5 w-3.5" /> Check something else
            </Button>
            <a className="rounded-lg p-1.5 text-[var(--text-2)] hover:bg-[var(--surface-2)] hover:text-[var(--text)]" href={GUIDE_URL} target="_blank" rel="noreferrer" aria-label="User guide" title="User guide">
              <Icon name="help" />
            </a>
            <Button variant="ghost" className="!px-2" onClick={() => setShowSettings(true)}>
              <Icon name="gear" className="h-3.5 w-3.5" /> Settings
            </Button>
          </div>
        </div>

        {report && !loading && !showSettings && !pasting && !simple && (
          <>
            <nav className="flex gap-0.5 px-2 pb-1.5" role="tablist" aria-label="Report sections" onKeyDown={onTabKey}>
              {groups.map((g) => {
                const on = g === group;
                const count = g.tabs[0]!.count;
                return (
                  <button
                    key={g.id}
                    type="button"
                    role="tab"
                    aria-selected={on}
                    tabIndex={on ? 0 : -1}
                    onClick={() => (g.id === 'overview' ? backToSummary() : openTab(g.id))}
                    className={`relative flex-1 whitespace-nowrap rounded-lg px-1.5 py-1.5 text-xs font-medium transition-colors ${on ? 'bg-[var(--accent-soft)] text-[var(--accent)]' : 'text-[var(--text-2)] hover:bg-[var(--surface-2)] hover:text-[var(--text)]'}`}
                  >
                    {g.label}
                    {count !== undefined && count > 0 && <span className="ml-1 text-[10px] text-[var(--text-3)]">{count}</span>}
                    {g.tabs.some((t) => t.alert) && <span className="absolute right-0.5 top-0.5 h-1.5 w-1.5 rounded-full bg-[var(--bad)]" role="img" aria-label="has warnings" />}
                  </button>
                );
              })}
            </nav>
            {group && group.tabs.length > 1 && (
              <nav className="flex gap-1 border-t border-[var(--border)] px-2 py-1" role="tablist" aria-label={`${group.label} pages`} onKeyDown={onTabKey}>
                {group.tabs.map((t) => (
                  <button key={t.id} type="button" role="tab" aria-selected={tab === t.id} tabIndex={tab === t.id ? 0 : -1} onClick={() => openTab(t.id)} className={`rounded-md px-2 py-1 text-[11px] font-medium ${tab === t.id ? 'bg-[var(--surface-2)] text-[var(--text)]' : 'text-[var(--text-2)] hover:text-[var(--text)]'}`}>
                    {TAB_LABEL[t.id]}
                    {t.count !== undefined && t.count > 0 && <span className="ml-1 text-[10px] text-[var(--text-3)]">{t.count}</span>}
                    {t.alert && <span className="ml-1 inline-block h-1.5 w-1.5 rounded-full bg-[var(--bad)]" role="img" aria-label="has warnings" />}
                  </button>
                ))}
              </nav>
            )}
          </>
        )}
      </header>

      <main className="p-3">
        {saveFailed && (
          <div className="mb-3 flex items-start gap-2 rounded-lg border border-[var(--bad)] bg-[var(--bad-soft)] p-2.5 text-xs" role="alert">
            <p className="flex-1">Your last change wasn’t saved: this browser refused to store it, usually because the disk is full. Free some space and try again.</p>
            <button type="button" className="font-medium underline" onClick={() => setSaveFailed(false)}>OK</button>
          </div>
        )}
        {showSettings ? (
          <SettingsPanel settings={settings} onClose={() => setShowSettings(false)} onSaved={setSettings} />
        ) : pasting ? (
          <PasteBox
            onFile={() => fileInput.current?.click()}
            onExample={() => { setPasting(false); void analyze(async () => EXAMPLE_EMAIL, { kind: 'file', name: 'Example phishing email' }); }}
            onCancel={() => setPasting(false)}
            onSubmit={(raw) => {
              setPasting(false);
              void analyze(async () => {
                if (raw.length > MAX_EMAIL_BYTES) throw new Error(`The pasted text is too large. Unmask analyzes emails up to ${MAX_EMAIL_BYTES / 1024 / 1024} MB.`);
                return raw;
              }, { kind: 'file', name: pastedKind(raw) === 'email' ? 'Pasted email' : 'Pasted message' });
            }}
          />
        ) : (
          <>
            {source?.kind === 'peek' && openedSincePeek && (
              <div className="mb-2.5 rounded-lg bg-[var(--warn-soft)] px-2.5 py-2 text-xs text-[var(--warn)]">
                <div className="flex items-center justify-between gap-2">
                  <span className="font-medium">You have now opened this email in Gmail</span>
                  <button type="button" className="shrink-0 font-medium underline" onClick={backToGmail}>
                    Follow Gmail
                  </button>
                </div>
                <p className="mt-0.5 text-[11px] text-[var(--text-2)]">
                  {report && report.trackers.remoteImages > 0
                    ? `Gmail has loaded its images${report.trackers.pixels.length ? `, including ${report.trackers.pixels.length} tracking pixel${report.trackers.pixels.length === 1 ? '' : 's'}` : ''}, so the sender can now tell you opened it.`
                    : 'This email has no remote images, so opening it told the sender nothing.'}
                </p>
              </div>
            )}
            {source?.kind === 'peek' && !openedSincePeek && (
              <div className="mb-2.5 rounded-lg bg-[var(--accent-soft)] px-2.5 py-2 text-xs text-[var(--accent)]">
                <div className="flex items-center justify-between gap-2">
                  <span className="font-medium">Peeking: not opened in Gmail</span>
                  <button type="button" className="shrink-0 font-medium underline" onClick={backToGmail}>
                    Back to Gmail
                  </button>
                </div>
                <p className="mt-0.5 text-[11px] text-[var(--text-2)]">Unmask has not loaded any of this email’s images or links, so none of its trackers have fired. The Message tab shows it with images blocked.</p>
              </div>
            )}
            {source?.kind === 'file' && (
              <div className="mb-2.5 flex items-center justify-between gap-2 rounded-lg bg-[var(--accent-soft)] px-2.5 py-1.5 text-xs text-[var(--accent)]">
                <span className="truncate">Showing {source.name}</span>
                {gmail.status === 'ready' && (
                  <button type="button" className="shrink-0 font-medium underline" onClick={backToGmail}>
                    Back to Gmail
                  </button>
                )}
              </div>
            )}

            {source?.kind !== 'file' && messages.length > 1 && tab === 'overview' && (
              <select
                className="mb-2.5 w-full rounded-lg border border-[var(--border)] bg-[var(--surface)] px-2 py-1.5 text-xs text-[var(--text)]"
                value={source?.kind === 'gmail' ? source.key : ''}
                onChange={(e) => setSelectedKey(e.target.value)}
                aria-label="Which message in this thread"
              >
                {messages.map((m, i) => (
                  <option key={messageKey(m)} value={messageKey(m)}>
                    Message {i + 1} of {messages.length}: {m.fromName || m.fromEmail || 'Unknown sender'}
                  </option>
                ))}
              </select>
            )}

            {loading && (
              <div className="flex flex-col items-center gap-2 py-16 text-sm text-[var(--text-2)]" role="status">
                <Spinner /> Reading and analyzing the email…
              </div>
            )}

            {error && !loading && (
              <div className="rounded-xl border border-[var(--bad)]/30 bg-[var(--bad-soft)] p-3 text-sm" role="alert">
                <p className="font-semibold text-[var(--bad)]">Could not analyze this email</p>
                <p className="mt-1 text-xs text-[var(--text-2)]">{error.message}</p>
                <div className="mt-2.5 flex flex-wrap gap-1.5">
                  {source?.kind === 'gmail' && (
                    <Button onClick={retry}>
                      <Icon name="refresh" className="h-3.5 w-3.5" /> Try again
                    </Button>
                  )}
                  <Button onClick={() => fileInput.current?.click()}>
                    <Icon name="upload" className="h-3.5 w-3.5" /> Open .eml file
                  </Button>
                </div>
                {error.details.length > 0 && (
                  <details className="mt-2.5 text-xs">
                    <summary className="cursor-pointer select-none text-[var(--text-2)]">Technical details</summary>
                    <ul className="mt-1 space-y-0.5 break-all font-mono text-[10px] text-[var(--text-2)]">
                      {error.details.map((d, i) => (
                        <li key={i}>{d}</li>
                      ))}
                    </ul>
                    <div className="mt-1">
                      <CopyButton value={error.details.join('\n')} label="Copy details" />
                    </div>
                  </details>
                )}
              </div>
            )}

            {!report && !loading && !error && <EmptyState status={gmail.status} app={gmail.app} onReload={gmail.reloadTab} inboxStatus={gmail.inboxStatus} onExample={() => void analyze(async () => EXAMPLE_EMAIL, { kind: 'file', name: 'Example phishing email' })} />}

            {report && !loading && (
              <>
                {tab === 'overview' ? (
                  <VerdictCard report={report} simple={simple} />
                ) : (
                  <div className="mb-3 flex items-center justify-between gap-2">
                    <button
                      type="button"
                      onClick={backToSummary}
                      className="inline-flex shrink-0 items-center gap-1 whitespace-nowrap rounded-lg py-1 pl-1 pr-2 text-xs font-medium text-[var(--accent)] hover:bg-[var(--accent-soft)]"
                    >
                      <Icon name="back" className="h-3.5 w-3.5" /> Back to summary
                    </button>
                    <span className="truncate text-[11px] text-[var(--text-3)]" title={report.email.subject}>
                      {report.email.subject}
                    </span>
                  </div>
                )}
                {/* Remount tab content per analysis so per-link/attachment results don't leak between emails. */}
                <div className={tab === 'overview' ? 'pt-3' : ''} key={runId.current}>
                  {tab === 'overview' && (
                    <>
                      {helper && <AskHelperCard report={report} name={helper.name} email={helper.email} phone={helper.phone} home={homeOf()} />}
                      {settings.onDeviceAi && <AiCard report={report} onFindings={onFindings} />}
                      <Overview
                        report={report}
                        privateReports={settings.org?.hidePublicReports}
                        canHighlight={canHighlight}
                        onHoverFinding={onHoverFinding}
                        onOpenFinding={onOpenFinding}
                        onOpenTab={(t) => openTab(t)}
                        simple={simple}
                        helper={helper}
                        home={homeOf()}
                        onReport={currentMessage ? { app: gmail.app === 'gmail' ? 'Gmail' : 'Outlook', run: () => gmail.reportPhishing(currentMessage) } : undefined}
                        exportCard={
                          <ReportCard
                            report={report}
                            privateReports={settings.org?.hidePublicReports}
                            raw={raw}
                            gmailAccount={currentMessage && gmail.app === 'gmail' ? (gmail.state?.accountIndex ?? '0') : null}
                            onReportInGmail={currentMessage && gmail.app === 'gmail' ? () => gmail.reportPhishing(currentMessage) : undefined}
                          />
                        }
                      />
                      {settings.simpleMode && !report.notChecked && (
                        <Button className="mt-3 w-full" aria-expanded={expert} onClick={() => setExpert(!expert)}>{expert ? 'Hide expert details' : 'Show expert details'}</Button>
                      )}
                    </>
                  )}
                  {tab === 'sender' && <SenderTab report={report} settings={settings} domainAge={domainAge} intel={intel} onCheckIntel={() => void checkIntel(report, runId.current)} onCheckAge={() => void checkDomainAge(report, runId.current)} onHoverSender={(on) => highlight(on ? { kind: 'sender' } : null)} />}
                  {tab === 'links' && (
                    <LinksTab
                      onTraced={(from, urls) => setReport((r) => (r ? { ...r, traced: [...(r.traced ?? []).filter((t) => t.from !== from), { from, urls }] } : r))}
                      report={report}
                      settings={settings}
                      onSettingsChange={setSettings}
                      onFindings={onFindings}
                      focusIndex={focus?.linkIndex ?? null}
                      onHoverLink={onHoverLink}
                    />
                  )}
                  {tab === 'attachments' && (
                    <AttachmentsTab
                      report={report}
                      settings={settings}
                      onSettingsChange={setSettings}
                      onFindings={onFindings}
                      focusSha={focus?.sha256 ?? null}
                      onHoverAttachment={onHoverAttachment}
                    />
                  )}
                  {tab === 'documents' && (
                    <DocumentsTab
                      report={report}
                      settings={settings}
                      onSettingsChange={setSettings}
                      onFindings={onFindings}
                      focusSha={focus?.sha256 ?? null}
                      onOpenLinks={() => openTab('links')}
                    />
                  )}
                  {tab === 'body' && <BodyTab report={report} initialReveal={focus?.revealHidden} focusPixel={focus?.pixel} onHoverUrl={canHighlight ? onHoverUrl : undefined} />}
                  {tab === 'headers' && <HeadersTab report={report} initialFilter={focus?.headerKey} />}
                  {tab === 'privacy' && (
                    <PrivacyTab
                      report={report}
                      onShowPixel={(n) => openTab('body', { tab: 'body', pixel: n })}
                      onHoverPixel={canHighlight ? (p) => highlight(p ? { kind: 'pixel', src: p.src, n: p.n } : null) : undefined}
                    />
                  )}
                </div>
              </>
            )}
          </>
        )}
      </main>

      {dragging && (
        <div className="pointer-events-none fixed inset-2 z-30 flex items-center justify-center rounded-2xl border-2 border-dashed border-[var(--accent)] bg-[var(--accent-soft)]/95 text-sm font-medium text-[var(--accent)]">
          Drop the .eml file to analyze it
        </div>
      )}
    </div>
  );
}

function EmptyState({
  status,
  app,
  onReload,
  inboxStatus,
  onExample,
}: {
  status: ReturnType<typeof useGmail>['status'];
  app: ReturnType<typeof useGmail>['app'];
  onReload: () => void;
  inboxStatus: ReturnType<typeof useGmail>['inboxStatus'];
  onExample: () => void;
}) {
  const name = app === 'outlook' ? 'Outlook' : 'Gmail';
  const [inbox, setInbox] = useState<InboxStatus | null>(null);
  useEffect(() => {
    if (status !== 'ready' || app !== 'gmail') return;
    let live = true;
    const check = () => void inboxStatus().then((s) => live && setInbox(s));
    check();
    const t = setInterval(check, 2000);
    return () => {
      live = false;
      clearInterval(t);
    };
  }, [status, app, inboxStatus]);
  const tile = 'group flex flex-col items-start gap-1 rounded-2xl border border-[var(--border)] bg-[var(--surface)] p-3 text-left shadow-[var(--shadow)] transition-[border-color,transform] hover:-translate-y-px hover:border-[var(--border-strong)]';
  const tileIcon = 'mb-1 grid h-8 w-8 place-items-center rounded-xl bg-[var(--accent-soft)] text-[var(--accent)]';
  const ready = status === 'ready';
  return (
    <div className="unmask-rise px-1 pb-8 pt-6">
      <div className="text-center">
        <div className="relative mx-auto mb-4 h-16 w-16">
          <div className="absolute -inset-4 rounded-full bg-[var(--accent-soft)] blur-xl" aria-hidden="true" />
          <img src="/icon/128.png" alt="" className="relative h-16 w-16" />
        </div>
        <p className={`mx-auto mb-3 inline-flex items-center gap-1.5 rounded-full border px-2.5 py-1 text-[11px] font-medium ${ready ? 'border-[var(--accent-border)] bg-[var(--accent-soft)] text-[var(--accent)]' : 'border-[var(--border-strong)] text-[var(--text-2)]'}`} role="status">
          <span className={`h-1.5 w-1.5 rounded-full ${ready ? 'bg-[var(--accent)]' : 'bg-[var(--text-3)]'}`} aria-hidden="true" />
          {ready ? `Protecting ${name}` : status === 'no-script' ? `${name} needs a reload` : 'Waiting for Gmail or Outlook'}
        </p>
        {ready && (
          <>
            <h1 className="text-lg font-semibold tracking-tight">Open an email to inspect it</h1>
            <p className="mx-auto mt-1 max-w-[300px] text-xs leading-relaxed text-[var(--text-2)]">Unmask checks who really sent it, where its links go, what its files hide and any hidden text, on this device.</p>
          </>
        )}
        {status === 'no-script' && (
          <>
            <h1 className="text-lg font-semibold tracking-tight">Reload {name} to connect Unmask</h1>
            <p className="mt-1 text-xs text-[var(--text-2)]">{name} was already open when Unmask was installed or updated.</p>
            <Button variant="primary" className="mt-3" onClick={onReload}>
              <Icon name="refresh" className="h-3.5 w-3.5" /> Reload {name}
            </Button>
          </>
        )}
        {status === 'not-gmail' && (
          <>
            <h1 className="text-lg font-semibold tracking-tight">Open Gmail or Outlook to start</h1>
            <p className="mt-1 text-xs text-[var(--text-2)]">Then open any email. Unmask checks it automatically. You can still use the tools below.</p>
          </>
        )}
      </div>

      {ready && app === 'gmail' && (
        <div className="mx-auto mt-5 max-w-[340px] rounded-2xl border border-[var(--accent-border)] bg-[var(--accent-soft)] p-3 text-xs text-[var(--text-2)]">
          <p className="flex items-center gap-1.5 font-semibold text-[var(--text)]"><Icon name="eye" className="h-3.5 w-3.5 text-[var(--accent)]" /> Check emails without opening them</p>
          <p className="mt-1">Click <strong className="text-[var(--text)]">Peek</strong> next to a sender in your inbox: a text-only preview, so trackers never fire.</p>
          {inbox && inbox.peekButtons > 0 && <p className="mt-1.5 text-[var(--good)]">✓ Ready on {inbox.peekButtons} email{inbox.peekButtons === 1 ? '' : 's'} in this list.</p>}
          {inbox && !inbox.peekEnabled && <p className="mt-1.5 text-[var(--warn)]">Peek is switched off in Settings → Protection inside your mailbox.</p>}
          {inbox && inbox.peekEnabled && inbox.rows > 0 && inbox.peekButtons === 0 && <p className="mt-1.5 text-[var(--warn)]">Adding Peek buttons to {inbox.rows} emails…</p>}
          {inbox && inbox.peekEnabled && inbox.rows === 0 && <p className="mt-1.5 text-[var(--text-3)]">Open your inbox or a label to see the email list.</p>}
        </div>
      )}
      {ready && app === 'outlook' && (
        <p className="mx-auto mt-3 max-w-[320px] text-center text-[11px] text-[var(--text-3)]">In Outlook on the web, header checks (SPF, DKIM, DMARC) need … → View → View message source, pasted in with “Check something else”.</p>
      )}

      <WeeklyCard />
      <ErrorBoundary quiet><RecapCard /></ErrorBoundary>

      <h2 className="mb-2 mt-6 px-1 text-[11px] font-semibold uppercase tracking-wider text-[var(--text-3)]">Tools</h2>
      <div className="grid grid-cols-2 gap-2">
        <a className={tile} href={browser.runtime.getURL('/check.html')} target="_blank" rel="noopener noreferrer">
          <span className={tileIcon}><Icon name="paste" className="h-4 w-4" /></span>
          <span className="text-[13px] font-semibold text-[var(--text)]">Check a text or link</span>
          <span className="text-[11px] leading-snug text-[var(--text-3)]">SMS, WhatsApp, a link</span>
        </a>
        <a className={tile} href={browser.runtime.getURL('/practice.html')} target="_blank" rel="noopener noreferrer">
          <span className={tileIcon}><Icon name="flag" className="h-4 w-4" /></span>
          <span className="text-[13px] font-semibold text-[var(--text)]">Spot the scam</span>
          <span className="text-[11px] leading-snug text-[var(--text-3)]">A 10-email quiz</span>
        </a>
        <button type="button" className={tile} onClick={onExample}>
          <span className={tileIcon}><Icon name="mask" className="h-4 w-4" /></span>
          <span className="text-[13px] font-semibold text-[var(--text)]">See an example</span>
          <span className="text-[11px] leading-snug text-[var(--text-3)]">A made-up phishing email</span>
        </button>
        <a className={tile} href="https://praneeth132006.github.io/Unmask/domain.html" target="_blank" rel="noopener noreferrer">
          <span className={tileIcon}><Icon name="shield" className="h-4 w-4" /></span>
          <span className="text-[13px] font-semibold text-[var(--text)]">Is your domain safe?</span>
          <span className="text-[11px] leading-snug text-[var(--text-3)]">Can scammers fake it</span>
        </a>
      </div>

      <details className="mx-auto mt-5 rounded-2xl border border-dashed border-[var(--border-strong)] px-3 py-2 text-xs text-[var(--text-2)]">
        <summary className="cursor-pointer select-none font-medium text-[var(--text)]">Using another mail app?</summary>
        <p className="mt-1.5 pb-1">Save the email as an <strong className="text-[var(--text)]">.eml</strong> file and drop it here, or paste it with “Check something else” above. Outlook users can also add the <a className="text-[var(--accent)]" href="https://praneeth132006.github.io/Unmask/outlook.html" target="_blank" rel="noopener noreferrer">Outlook add-in</a>.</p>
      </details>
    </div>
  );
}

function PasteBox({ onSubmit, onCancel, onFile, onExample }: { onSubmit: (raw: string) => void; onCancel: () => void; onFile: () => void; onExample: () => void }) {
  const [raw, setRaw] = useState('');
  return (
    <div className="space-y-2.5">
      <div className="flex items-center gap-1">
        <Button variant="ghost" className="!px-1.5" onClick={onCancel} aria-label="Back">
          <Icon name="back" />
        </Button>
        <h2 className="text-[15px] font-semibold">Check something else</h2>
      </div>
      <label htmlFor="unmask-paste" className="block text-xs text-[var(--text-2)]">Paste a text message, a chat, a link, or a whole email.</label>
      <textarea
        id="unmask-paste"
        autoFocus
        value={raw}
        onChange={(e) => setRaw(e.target.value)}
        className="h-48 w-full rounded-xl border border-[var(--border-strong)] bg-[var(--surface)] p-2.5 font-mono text-[11px] text-[var(--text)] focus:border-[var(--accent)]"
      />
      <div className="flex flex-wrap gap-2">
        <Button variant="primary" disabled={!raw.trim()} onClick={() => onSubmit(raw)}>
          Check it
        </Button>
        <Button onClick={onFile}><Icon name="upload" className="h-3.5 w-3.5" /> Open an email file (.eml)</Button>
        <Button variant="ghost" onClick={onExample}>See an example</Button>
      </div>
      <details className="text-xs text-[var(--text-2)]">
        <summary className="cursor-pointer select-none font-medium text-[var(--text)]">How to copy a whole email</summary>
        <p className="mt-1.5"><strong className="text-[var(--text)]">Gmail:</strong> open the email → ⋮ → <em>Show original</em> → <em>Copy to clipboard</em>.</p>
        <p className="mt-1"><strong className="text-[var(--text)]">Outlook:</strong> open the email → … → <em>View</em> → <em>View message source</em>, then copy all of it.</p>
      </details>
    </div>
  );
}
