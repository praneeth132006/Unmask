/**
 * Protection inside Gmail, without opening the side panel:
 * - analyzes each email you open and shows a banner above risky ones
 * - badges risky senders in the inbox list
 * - asks "Wait, this goes to …" before a risky link opens
 * - warns when Reply would go to a different address than the sender
 * Everything runs locally. Dependencies are injected so it can be tested
 * against a fake Gmail page.
 */
import { askHelperLink, familyBlocks, validHelper, type MailHome } from './family';
import type { StatEvent } from './stats';
import type { Report } from '../core/types';
import type { FetchRawResponse, GmailMessageRef, GmailState } from './messages';
import type { SenderHistory } from '../analyzers/history';
import type { ProtectionList } from '../analyzers/protection';
import type { RadarFeed } from '../analyzers/radar';
import { recapTags } from './recap';
import { findMessageRoot } from './highlight';
import { BADGE_ATTR, BANNER_ATTR, PEEK_ATTR, matchPageTheme, setInPageTextSize, confirmDialog, createBadge, createBanner, createNotCheckedStrip, createPeekButton, showPeekCard, topReasons, type DialogOptions } from './inpage';
import { plainSummary } from '../core/plain';
import { isNotChecked, peekPrivacyLines, verdictLabel } from '../core/facts';
import { contactWarning, linkWarning, pruneVerdicts, quickVerdict, replyWarning, type StoredVerdict } from './protect';
import { press } from './gmailActions';
import { inspectLink } from '../analyzers/links';
import { SEVERITY_RANK } from '../core/score';
import { safeUrl } from './domain';
import { debounceMax } from './schedule';

export interface ProtectSettings {
  gmailBanner: boolean;
  inboxBadges: boolean;
  clickProtection: boolean;
  senderHistory: boolean;
  /** "Peek" pill on inbox rows. */
  peekButtons?: boolean;
  /** Check unread rows automatically, before they're opened. */
  scanInbox?: boolean;
  /** Family mode: no way past a High risk warning, and an "Ask <helper>" button. */
  familyMode?: boolean;
  helperName?: string;
  helperEmail?: string;
  helperPhone?: string;
  /** Larger text, in the banners and dialogs too. */
  largeText?: boolean;
  /** Set by the organisation: a line to show on warnings. */
  org?: { helpText: string; helpUrl: string };
}

/** Where a mail web app keeps its messages. Gmail is the default; Outlook on the web has its own. */
export interface MailSite {
  /** Container of one open message. */
  findRoot(doc: Document, key: string): Element | null;
  /** The message container an element (link, button) sits in. */
  rootOf(el: Element): Element | null;
  keyOfRoot(root: Element): string;
  /** The rendered email body inside a message container. */
  bodyOf(root: Element): Element | null;
  /** Selector matching any rendered email body, for link clicks. */
  bodySelector: string;
  /** The open conversation's id, to remember its verdict for the inbox list. */
  threadId(doc: Document): string | null;
  /** Inbox list rows, when the site has them. */
  inboxRows?(doc: Document): { row: Element; sender: Element; address: string; name: string; thread: string }[];
  /** The message to download for an inbox row, so it can be checked without opening it. */
  refForRow?(row: Element, thread: string): GmailMessageRef | null;
  /** Where a new message can be written in this mail app. */
  home?(doc: Document, state: GmailState | null): MailHome;
  /** Unread rows in the list. */
  isUnread?(row: Element): boolean;
  /** Where the badge and Peek button go in a row, so they're always visible. */
  chipHost?(row: Element, sender: Element): Element | null;
}

export const GMAIL_SITE: MailSite = {
  home: (_doc, state) => ({ app: 'gmail', account: state?.accountIndex ?? '0' }),
  findRoot: (doc, key) => findMessageRoot(doc, { permId: key.startsWith('msg-') ? key : null, legacyId: key.startsWith('msg-') ? null : key, fromName: '', fromEmail: '', subject: '' }),
  rootOf: (el) => el.closest('[data-message-id], [data-legacy-message-id]'),
  keyOfRoot: (root) => {
    const perm = root.getAttribute('data-message-id')?.replace(/^#/, '');
    return perm && perm.startsWith('msg-') ? perm : (root.getAttribute('data-legacy-message-id') ?? '');
  },
  bodyOf: (root) => root.querySelector('.a3s, [data-message-body]'),
  bodySelector: '.a3s, [data-message-body]',
  threadId: (doc) => doc.querySelector('h2[data-thread-perm-id]')?.getAttribute('data-thread-perm-id')?.replace(/^#/, '') ?? null,
  inboxRows: (doc) =>
    Array.from(doc.querySelectorAll('tr.zA')).flatMap((row) => {
      const sender = row.querySelector('[email]');
      if (!sender) return [];
      return [{
        row,
        sender,
        address: sender.getAttribute('email') ?? '',
        name: sender.getAttribute('name') ?? sender.textContent?.trim() ?? '',
        thread: row.querySelector('[data-thread-id]')?.getAttribute('data-thread-id')?.replace(/^#/, '') ?? '',
      }];
    }),
  // A thread's id is its first message's id: thread-f:N belongs to msg-f:N.
  refForRow: (row, thread) => {
    const n = thread.match(/^thread-([af]):(\d+)$/);
    // Prefer the conversation's latest message when Gmail exposes it; otherwise its first.
    const hex = (attr: string) => {
      const v = row.querySelector(`[${attr}]`)?.getAttribute(attr) ?? null;
      return v && /^[0-9a-f]+$/i.test(v) ? v : null;
    };
    const last = hex('data-legacy-last-non-draft-message-id') ?? hex('data-legacy-last-message-id');
    const legacy = last ?? hex('data-legacy-thread-id');
    if (!n && !legacy) return null;
    const subject = row.querySelector('.bog, .bqe, [data-thread-id]')?.textContent?.trim() ?? '';
    return { permId: last ? null : n ? `msg-${n[1]}:${n[2]}` : null, legacyId: legacy, fromName: '', fromEmail: '', subject };
  },
  isUnread: (row) => row.classList.contains('zE'),
  chipHost: (row) => row.querySelector('.xT') ?? row.querySelector('[data-thread-id]')?.closest('td') ?? null,
};

export interface ProtectDeps {
  /** Defaults to Gmail. */
  site?: MailSite;
  doc: Document;
  win: Window;
  readState: () => GmailState;
  fetchRaw: (ref: GmailMessageRef) => Promise<FetchRawResponse>;
  analyze: (raw: string, extras: AnalyzeExtras) => Promise<Report>;
  settings: () => ProtectSettings;
  loadHistory: () => Promise<SenderHistory>;
  loadProtection?: () => Promise<ProtectionList>;
  /** Scam radar fingerprints, downloaded; undefined when it is off. */
  loadRadar?: () => Promise<RadarFeed | undefined>;
  rememberSender: (report: Report) => Promise<void>;
  loadVerdicts: () => Promise<Record<string, StoredVerdict>>;
  saveVerdicts: (v: Record<string, StoredVerdict>) => Promise<void>;
  /** Emails whose warning the user hid, so it stays hidden after a reload. */
  loadDismissed?: () => Promise<string[]>;
  saveDismissed?: (keys: string[]) => Promise<void>;
  openPanel?: () => void;
  /** Opens the side panel on a message that was peeked at, not opened. */
  openPeekInPanel?: (ref: GmailMessageRef) => void;
  /** A private sandbox picture of a link's page, when urlscan.io is set up. */
  previewLink?: (url: string) => Promise<{ image: string; caption: string } | { error: string; link?: string }>;
  /** Whether "Preview safely" can be offered now (a urlscan.io key is set). */
  canPreview?: () => boolean;
  /** Counts what Unmask did, for the weekly summary (kept on this device). */
  onEvent?: (e: StatEvent) => void;
  /** Family mode only: something the helper may want to know about. */
  onFamilyEvent?: (what: 'opened' | 'link' | 'reply', report: Report) => void;
  debounceMs?: number;
}

/** What the analysis needs besides the email itself. */
export interface AnalyzeExtras {
  history?: SenderHistory;
  protection?: ProtectionList;
  radar?: RadarFeed;
}

const ROW_ATTR = 'data-unmask-row';
const CHIPS_ATTR = 'data-unmask-chips';
const BYPASS_ATTR = 'data-unmask-bypass';

export function messageKey(m: GmailMessageRef): string {
  return m.permId ?? m.legacyId ?? '';
}

/** "Reply" and "Reply all" in the languages Gmail and Outlook are used in most. */
const REPLY_LABELS = new Set([
  'reply', 'reply all', 'reply to all', 'responder', 'responder a todos', 'antworten', 'allen antworten', 'répondre', 'répondre à tous', 'rispondi', 'rispondi a tutti',
  'beantwoorden', 'allen beantwoorden', 'odpowiedz', 'odpowiedz wszystkim', 'svara', 'svara alla', 'yanıtla', 'tümünü yanıtla', 'balas', 'balas ke semua', 'balas semua',
  'ответить', 'ответить всем', 'відповісти', 'відповісти всім', 'जवाब दें', 'उत्तर दें', 'सभी को जवाब दें', 'सभी को उत्तर दें', '返信', '全員に返信', '回复', '全部回复', '回覆', '全部回覆', '답장', '전체답장', 'رد', 'الرد على الكل',
]);
/** Gmail's own classes for its Reply and Reply all controls, whatever the language. */
const REPLY_CLASS = '.aaq, .bkH, .bkI';

function replyButton(target: Element): Element | null {
  const known = target.closest(REPLY_CLASS);
  if (known) return known;
  const el = target.closest('button, [role="button"], [role="link"], [role="menuitem"], .ams');
  if (!el) return null;
  const label = (el.getAttribute('aria-label') ?? el.getAttribute('data-tooltip') ?? el.textContent ?? '').trim();
  return REPLY_LABELS.has(label.toLowerCase()) ? el : null;
}

/** The address behind a clicked element: ordinary links, image-map areas and links drawn in SVG. */
function linkAt(target: Element): { el: Element; href: string } | null {
  for (let el: Element | null = target; el; el = el.parentElement) {
    if (!/^(a|area)$/i.test(el.localName)) continue;
    const href = el.getAttribute('href') ?? el.getAttribute('xlink:href') ?? el.getAttributeNS('http://www.w3.org/1999/xlink', 'href');
    if (href) return { el, href: href.trim().replace(/^\/\//, 'https://') };
  }
  return null;
}

/** Waits between attempts after Gmail refuses to hand over an email; then it takes a click on "Try again". */
const RETRY_AFTER_MS = [2_000, 10_000, 60_000];
/** How long a click waits for a check that is still running. */
const HOLD_CLICK_MS = 3_000;
/** Unread emails checked per hour, so a full inbox never floods the mail service. */
const SCANS_PER_HOUR = 120;

export function startProtection(deps: ProtectDeps): { stop: () => void; scan: () => Promise<void>; update: (ref: GmailMessageRef, report: Report) => void; recheck: () => void; reports: Map<string, Report>; inboxStatus: () => { rows: number; peekButtons: number; peekEnabled: boolean } } {
  const { doc, win } = deps;
  const site = deps.site ?? GMAIL_SITE;
  const reports = new Map<string, Report>();
  const inflight = new Map<string, Promise<Report | null>>();
  const failures = new Map<string, { count: number; nextAt: number; reason: string }>();
  /** Banners drawn here. Looked up by element, never by attribute: an email can carry our attribute itself. */
  const banners = new Map<string, { el: HTMLElement; state: string }>();
  const dismissed = new Set<string>();
  void (deps.loadDismissed?.() ?? Promise.resolve([])).catch(() => []).then((keys) => {
    for (const k of keys) {
      dismissed.add(k);
      const report = banners.has(k) ? reports.get(k) : undefined;
      if (report) drawBanner(k, report);
    }
  });
  const setDismissed = (key: string, on: boolean) => {
    if (on) dismissed.add(key);
    else dismissed.delete(key);
    void deps.saveDismissed?.([...dismissed].slice(-300)).catch(() => {});
  };
  let ownVerdicts: Record<string, StoredVerdict> = {};
  let history: SenderHistory | undefined;
  let stopped = false;
  const later = debounceMax(() => void scan(), deps.debounceMs ?? 500, 1500);

  const getVerdicts = async (): Promise<Record<string, StoredVerdict>> => ({ ...ownVerdicts, ...(await deps.loadVerdicts().catch(() => ({}))) });

  /** The message container around an element. Starts outside the email's own HTML, which could imitate one. */
  function rootFor(el: Element): Element | null {
    let start: Element = el;
    for (let b = el.closest(site.bodySelector); b; b = b.parentElement?.closest(site.bodySelector) ?? null) start = b.parentElement ?? b;
    return site.rootOf(start);
  }

  function placeBanner(key: string, state: string, make: (() => HTMLElement) | null) {
    const root = site.findRoot(doc, key);
    if (!root) return;
    const current = banners.get(key);
    if (current && make && current.state === state && root.contains(current.el)) return;
    current?.el.remove();
    banners.delete(key);
    const body = make && site.bodyOf(root);
    if (!make || !body?.parentElement) return;
    const banner = make();
    body.parentElement.insertBefore(banner, body);
    matchPageTheme(banner);
    banners.set(key, { el: banner, state });
  }

  function drawBanner(key: string, report: Report) {
    const s = deps.settings();
    if (!s.gmailBanner) return placeBanner(key, '', null);
    if (report.verdict === 'clear') {
      const files = report.unchecked?.find((u) => u.startsWith('The attached file'));
      if (report.notChecked) return placeBanner(key, 'unchecked', () => createNotCheckedStrip(doc, { reason: report.notChecked! }));
      return placeBanner(key, 'files', files ? () => createNotCheckedStrip(doc, { lead: 'files not checked.', reason: files, end: '' }) : null);
    }
    const plain = plainSummary(report);
    const label = verdictLabel(report);
    // Hidden, not gone: a warning someone was talked into closing can be brought back.
    if (dismissed.has(key)) {
      return placeBanner(key, `hidden:${label}`, () => createNotCheckedStrip(doc, { lead: `${label}.`, reason: 'You hid the warning for this email.', end: '', button: 'Show it', onRetry: () => { setDismissed(key, false); drawBanner(key, report); } }));
    }
    placeBanner(key, JSON.stringify([label, report.score, plain, s.familyMode, s.helperName, s.helperEmail, s.largeText, s.org?.helpText]), () =>
      createBanner(doc, {
        verdict: report.verdict,
        score: report.score,
        headline: plain.headline,
        reasons: plain.reasons.length ? plain.reasons : topReasons(report.findings),
        action: plain.action,
        ...askChoice(s, report),
        ...(s.org?.helpText ? { org: { text: s.org.helpText, url: s.org.helpUrl } } : {}),
        onOpenPanel: deps.openPanel,
        // In family mode a red warning stays: the person it protects shouldn't be talked into removing it.
        onDismiss: familyBlocks(s, report) ? undefined : () => { setDismissed(key, true); drawBanner(key, report); },
      }),
    );
  }

  function drawFailure(ref: GmailMessageRef) {
    const key = messageKey(ref);
    if (!deps.settings().gmailBanner || !failures.has(key)) return;
    placeBanner(key, 'failed', () =>
      createNotCheckedStrip(doc, {
        reason: 'The mail page didn’t give Unmask this email.',
        onRetry: () => {
          failures.delete(key);
          placeBanner(key, '', null);
          void checkOpen(ref, site.threadId(doc));
        },
      }),
    );
  }

  function analyzeMessage(ref: GmailMessageRef, thread: string | null, opened = false): Promise<Report | null> {
    const key = messageKey(ref);
    const running = inflight.get(key);
    if (running) return running;
    const run = runAnalysis(ref, key, thread, opened).finally(() => inflight.delete(key));
    inflight.set(key, run);
    return run;
  }

  /**
   * `thread` is the conversation the message belongs to, read before any waiting starts: by the time a
   * slow email has downloaded, another one may be open, and the verdict must not land on that.
   */
  async function runAnalysis(ref: GmailMessageRef, key: string, thread: string | null, opened: boolean): Promise<Report | null> {
    const res = await deps.fetchRaw(ref);
    if (!res.ok) throw new Error(res.error);
    if (stopped) return null;
    const s = deps.settings();
    history = s.senderHistory ? await deps.loadHistory().catch(() => undefined) : undefined;
    const protection = await deps.loadProtection?.().catch(() => undefined);
    const radar = await deps.loadRadar?.().catch(() => undefined);
    const report = await deps.analyze(res.raw, { history, protection, radar });
    if (stopped) return null;
    reports.set(key, report);
    failures.delete(key);
    if (!report.notChecked) deps.onEvent?.({ type: 'checked', key, verdict: report.verdict, ...recapTags(report) });
    if (opened && s.familyMode && report.verdict === 'high') deps.onFamilyEvent?.('opened', report);
    drawBanner(key, report);
    // Only mail the person opened: a stranger must not become "known" just by landing in the inbox.
    if (opened && s.senderHistory && !report.notChecked) await deps.rememberSender(report).catch(() => {});
    await storeVerdict(key, report, thread);
    return report;
  }

  async function storeVerdict(key: string, report: Report, thread: string | null) {
    if (thread && !report.notChecked) {
      // Read again just before writing: another tab may have saved verdicts meanwhile.
      const v = await getVerdicts();
      const prev = v[thread];
      // A thread is as risky as its riskiest message.
      if (!prev || prev.key === key || prev.score <= report.score || Date.now() - prev.at > 86_400_000) {
        const entry: StoredVerdict = { verdict: report.verdict, score: report.score, reasons: topReasons(report.findings), at: Date.now(), key };
        ownVerdicts = pruneVerdicts({ ...ownVerdicts, [thread]: entry });
        await deps.saveVerdicts(pruneVerdicts({ ...v, [thread]: entry })).catch(() => {});
      }
    }
  }

  /** Checks an open email. A failure is shown, retried a few times with growing pauses, then left to "Try again". */
  async function checkOpen(ref: GmailMessageRef, thread: string | null): Promise<Report | null> {
    const key = messageKey(ref);
    try {
      return await analyzeMessage(ref, thread, true);
    } catch (e) {
      if (stopped) return null;
      const count = (failures.get(key)?.count ?? 0) + 1;
      const wait = RETRY_AFTER_MS[count - 1];
      failures.set(key, { count, nextAt: wait === undefined ? Infinity : Date.now() + wait, reason: e instanceof Error ? e.message : String(e) });
      if (wait !== undefined) win.setTimeout(() => later.schedule(), wait);
      drawFailure(ref);
      return null;
    }
  }

  /** Checks an inbox row's email without opening it, and shows the result in a card. */
  async function peek(ref: GmailMessageRef, thread: string, sender: { name: string; address: string }) {
    const from = sender.name ? `${sender.name} <${sender.address}>` : sender.address;
    showPeekCard(doc, { state: 'loading', subject: ref.subject, from });
    try {
      const report = reports.get(messageKey(ref)) ?? (await analyzeMessage(ref, thread));
      if (!report) return;
      const plain = plainSummary(report);
      showPeekCard(doc, {
        state: 'done',
        subject: report.email.subject || ref.subject,
        from: report.email.from ? `${report.email.from.name ? `${report.email.from.name} ` : ''}<${report.email.from.address}>` : from,
        verdict: report.verdict,
        score: report.score,
        headline: plain.headline,
        reasons: plain.reasons,
        action: report.verdict === 'clear' && !report.notChecked ? undefined : plain.action,
        notChecked: isNotChecked(report),
        label: verdictLabel(report),
        privacy: peekPrivacyLines(report),
        preview: report.previewText,
        onReadSafely: deps.openPeekInPanel ? () => deps.openPeekInPanel!(ref) : undefined,
      });
      await badgeRows();
    } catch (e) {
      showPeekCard(doc, { state: 'error', subject: ref.subject, from, error: e instanceof Error ? e.message : String(e) });
    }
  }

  /** Unread rows checked automatically, one at a time: quickly at first, then at a gentle pace. */
  const scanned = new Set<string>();
  let recentScans: number[] = [];
  let scanning = false;
  async function scanUnread(rows: { row: Element; thread: string }[]) {
    if (scanning) return;
    scanning = true;
    let checked = 0;
    try {
      for (const { row, thread } of rows) {
        recentScans = recentScans.filter((t) => Date.now() - t < 3_600_000);
        if (stopped || !deps.settings().scanInbox || recentScans.length >= SCANS_PER_HOUR) break;
        if (!thread || scanned.has(thread) || !row.isConnected || !(site.isUnread?.(row) ?? false)) continue;
        const v = await getVerdicts();
        if (v[thread]) continue;
        const ref = site.refForRow?.(row, thread);
        if (!ref) continue;
        scanned.add(thread);
        recentScans.push(Date.now());
        if (await analyzeMessage(ref, thread).catch(() => null)) checked++;
        // Show results as they come once the pace slows down.
        if (checked && recentScans.length > 15) break;
        await new Promise((r) => setTimeout(r, 400));
      }
    } finally {
      scanning = false;
    }
    // Re-badge only when something new was checked; badgeRows calls back into this function.
    if (!checked || stopped) return;
    if (recentScans.length > 15) win.setTimeout(() => { if (!stopped) void badgeRows(); }, 2_000);
    else await badgeRows();
  }

  async function badgeRows() {
    const s = deps.settings();
    const rows = site.inboxRows?.(doc) ?? [];
    if (!s.inboxBadges && !s.peekButtons) {
      doc.querySelectorAll(`[${BADGE_ATTR}], [${PEEK_ATTR}], [${CHIPS_ATTR}]`).forEach((b) => b.remove());
      doc.querySelectorAll(`[${ROW_ATTR}]`).forEach((r) => r.removeAttribute(ROW_ATTR));
      return;
    }
    if (!rows.length) return;
    const v = await getVerdicts();
    if (s.senderHistory && !history) history = await deps.loadHistory().catch(() => undefined);
    for (const { row, sender, address, name, thread } of rows) {
      const stored = thread ? v[thread] : undefined;
      const result = stored ?? quickVerdict(name, address, history);
      const ref = s.peekButtons ? (site.refForRow?.(row, thread) ?? null) : null;
      const signature = `${address}|${thread}|${result.verdict}|${s.inboxBadges ? 1 : 0}|${ref ? 1 : 0}`;
      // Gmail redraws rows in place; the marker can outlive the elements it stands for.
      const intact = (!ref || row.querySelector(`[${PEEK_ATTR}]`)) && (!(s.inboxBadges && result.verdict !== 'clear') || row.querySelector(`[${BADGE_ATTR}]`));
      if (row.getAttribute(ROW_ATTR) === signature && intact) continue;
      row.setAttribute(ROW_ATTR, signature);
      row.querySelectorAll(`[${BADGE_ATTR}], [${PEEK_ATTR}], [${CHIPS_ATTR}]`).forEach((b) => b.remove());
      row.querySelectorAll(`[${CHIPS_ATTR}]`).forEach((c) => c.remove());
      const chips = doc.createElement('span');
      chips.setAttribute(CHIPS_ATTR, '');
      // Never shrink or wrap: Gmail clips long subjects, and our chips sit at the start.
      chips.style.cssText = 'display:inline-flex;align-items:center;flex:none;margin-right:6px;vertical-align:middle;white-space:nowrap;';
      if (s.inboxBadges && result.verdict !== 'clear') chips.append(createBadge(doc, result.verdict, result.reasons));
      if (ref) chips.append(createPeekButton(doc, () => void peek(ref, thread, { name, address }), `${name || address}${ref.subject ? `, ${ref.subject}` : ''}`));
      if (!chips.childElementCount) continue;
      // Where Gmail puts its own label chips: the start of the subject, which is never cut off.
      // (Right after the sender name, Gmail's fixed-width column hid them.)
      const host = site.chipHost?.(row, sender) ?? sender.parentElement;
      host?.insertBefore(chips, host.firstChild);
      for (const c of Array.from(chips.children)) matchPageTheme(c as HTMLElement);
    }
    if (s.scanInbox) void scanUnread(rows);
  }

  async function scan() {
    if (stopped) return;
    const s = deps.settings();
    setInPageTextSize(Boolean(s.largeText));
    if (s.gmailBanner || s.clickProtection) {
      let state: GmailState | null = null;
      try {
        state = deps.readState();
      } catch {
        state = null;
      }
      const thread = state?.messages.length ? site.threadId(doc) : null;
      for (const ref of state?.messages ?? []) {
        const key = messageKey(ref);
        if (!key) continue;
        const report = reports.get(key);
        const failure = failures.get(key);
        if (report) drawBanner(key, report);
        else if (failure && Date.now() < failure.nextAt) drawFailure(ref);
        else if (!inflight.has(key)) void checkOpen(ref, thread);
      }
    }
    await badgeRows();
  }

  type Choice = Pick<DialogOptions, 'proceedLabel' | 'ask' | 'note'>;
  /**
   * Family mode offers the helper on every warned email. On a High risk one (or one that couldn't be
   * checked) there is no "anyway" button at all.
   */
  function familyChoice(s: ProtectSettings, report: Report | undefined, proceedLabel: string, what: string): Choice {
    if (!s.familyMode) return { proceedLabel };
    const who = (s.helperName ?? '').trim();
    const ask = askChoice(s, report);
    if (report && !familyBlocks(s, report)) return { proceedLabel, ...ask };
    return { ...ask, note: `Family mode is on, so ${what} is stopped here. ${who ? `Ask ${who} to look first${s.helperPhone ? `: ${s.helperPhone}` : ''}.` : 'Show this to someone you trust first. You can add their address in Unmask’s settings.'}` };
  }

  /** "Ask Sam", when family mode is on and there is someone to ask. */
  function askChoice(s: ProtectSettings, report: Report | undefined): Pick<DialogOptions, 'ask'> {
    const helper = { name: s.helperName ?? '', email: s.helperEmail ?? '' };
    if (!s.familyMode || !report || !validHelper(helper)) return {};
    let state: GmailState | null = null;
    try {
      state = deps.readState();
    } catch {
      /* the page is changing */
    }
    return { ask: { label: `Ask ${helper.name.trim() || 'my helper'}`, href: askHelperLink(helper, report, site.home?.(doc, state) ?? null) } };
  }

  function stopEvent(e: Event) {
    e.preventDefault();
    e.stopImmediatePropagation();
  }

  async function guard(what: 'link' | 'reply', opts: DialogOptions, report?: Report): Promise<boolean> {
    const go = await confirmDialog(doc, opts);
    if (!go && report && deps.settings().familyMode) deps.onFamilyEvent?.(what, report);
    if (!go) deps.onEvent?.({ type: 'stopped', what, ...(report ? { key: report.email.messageId ?? `${report.email.from?.address}|${report.email.date}|${report.email.subject}`, high: report.verdict === 'high' } : {}) });
    return go;
  }

  // ---- reply -----------------------------------------------------------------
  /** The email a Reply control answers: the one around it, or the last one open for the bar below a thread. */
  function reportForReply(reply: Element | null): Report | undefined {
    const root = reply && rootFor(reply);
    if (root) return reports.get(site.keyOfRoot(root));
    let open: GmailMessageRef[] = [];
    try {
      open = deps.readState().messages;
    } catch {
      /* the page is changing */
    }
    return open.map((m) => reports.get(messageKey(m))).filter((x): x is Report => !!x).pop();
  }

  function replyDialog(s: ProtectSettings, report: Report | undefined): DialogOptions | null {
    if (!report) return null;
    const w = replyWarning(report);
    if (!w && report.verdict !== 'high') return null;
    const choice = familyChoice(s, report, 'Reply anyway', 'replying');
    if (report.verdict === 'high') {
      return {
        title: 'This looks like a scam. Don’t answer it',
        ...(w ? { target: w.replyTo } : {}),
        reasons: [...plainSummary(report).reasons.slice(0, 2), ...(w ? [`Your reply would go to ${w.replyTo}, not to ${w.from}.`] : []), 'Answering tells the scammer that someone reads this address.'],
        ...choice,
      };
    }
    return { title: 'Your reply will go somewhere else', target: w!.replyTo, reasons: [`The email came from ${w!.from}, but replies are set to go to ${w!.replyTo}.`, 'Scammers do this so the real person never sees your answer.'], ...choice };
  }

  async function onReply(e: Event, reply: Element, s: ProtectSettings) {
    if (reply.hasAttribute(BYPASS_ATTR)) return reply.removeAttribute(BYPASS_ATTR);
    const dialog = replyDialog(s, reportForReply(reply));
    if (!dialog) return;
    stopEvent(e);
    if (!(await guard('reply', dialog, reportForReply(reply)))) return;
    reply.setAttribute(BYPASS_ATTR, '');
    press(reply);
  }

  /** Gmail's R and A keys answer an email without any button being pressed. */
  async function onKey(e: KeyboardEvent) {
    if (stopped || e.ctrlKey || e.metaKey || e.altKey || !/^[ra]$/i.test(e.key) || !deps.settings().clickProtection) return;
    const t = e.target;
    if (!(t instanceof Element) || t.closest('input, textarea, select, [contenteditable=""], [contenteditable="true"], [role="textbox"]')) return;
    const button = Array.from(doc.querySelectorAll('button, [role="button"], [role="link"], .ams, .aaq')).filter((b) => replyButton(b) === b).pop();
    if (!button) return;
    const dialog = replyDialog(deps.settings(), reportForReply(button));
    if (!dialog) return;
    stopEvent(e);
    if (!(await guard('reply', dialog, reportForReply(button)))) return;
    button.setAttribute(BYPASS_ATTR, '');
    press(button);
  }

  // ---- links -----------------------------------------------------------------
  /** The finished check of an email, waiting a moment for one still running. */
  async function reportSoon(key: string): Promise<Report | undefined> {
    if (reports.has(key)) return reports.get(key);
    let run = inflight.get(key);
    if (!run && !failures.has(key)) {
      try {
        const ref = deps.readState().messages.find((m) => messageKey(m) === key);
        if (ref) run = checkOpen(ref, site.threadId(doc));
      } catch {
        /* the page is changing */
      }
    }
    if (run) await Promise.race([run.catch(() => null), new Promise((r) => win.setTimeout(r, HOLD_CLICK_MS))]);
    return reports.get(key);
  }

  /** For an email that couldn't be checked: judge the link alone. */
  function uncheckedDialog(s: ProtectSettings, href: string, text: string): DialogOptions | null {
    const link = inspectLink({ href, text, source: 'html' });
    const flags = link.flags.filter((f) => SEVERITY_RANK[f.severity] >= SEVERITY_RANK.medium);
    if (!flags.length && !s.familyMode) return null;
    return { title: 'Unmask hasn’t checked this email', target: link.host || href, reasons: [...flags.slice(0, 3).map((f) => f.label), 'The check didn’t finish, so there may be more wrong with it.'], ...familyChoice(s, undefined, 'Open anyway', 'opening links') };
  }

  async function onClick(e: MouseEvent) {
    // Button 1 is the mouse wheel, which opens a link in a new tab. It arrives as "auxclick".
    if (stopped || (e.button !== 0 && e.button !== 1) || !(e.target instanceof Element)) return;
    const s = deps.settings();
    if (!s.clickProtection) return;
    const reply = e.button === 0 ? replyButton(e.target) : null;
    if (reply && !reply.closest(site.bodySelector)) return onReply(e, reply, s);

    const link = linkAt(e.target);
    if (!link || !link.el.closest(site.bodySelector)) return;
    const { el, href } = link;
    const root = rootFor(el);
    if (!root) return;
    const key = site.keyOfRoot(root);
    const saferedirect = el.getAttribute('data-saferedirecturl');
    const contact = /^(tel|callto|sms|mailto):/i.test(href);
    if (!contact && !/^https?:\/\//i.test(href)) return;
    const known = reports.get(key);
    if (known && !known.notChecked && !(contact ? contactWarning(known, href) : linkWarning(known, href, saferedirect))) return;
    // Not judged yet: hold the click rather than let it through unchecked.
    stopEvent(e);
    const report = known ?? (await reportSoon(key));
    const url = safeUrl(href)?.href ?? href;
    let dialog: DialogOptions | null;
    if (!report || report.notChecked) dialog = contact ? null : uncheckedDialog(s, url, el.textContent ?? '');
    else if (contact) {
      const w = contactWarning(report, href);
      dialog = w && { ...w, ...familyChoice(s, report, /^mailto/i.test(href) ? 'Write anyway' : 'Call anyway', 'contacting them') };
    } else {
      const w = linkWarning(report, href, saferedirect);
      dialog = w && { title: 'Wait, this link goes to', target: w.host, reasons: w.reasons, ...familyChoice(s, report, 'Open anyway', 'opening links'), ...(deps.previewLink && deps.canPreview?.() ? { preview: () => deps.previewLink!(href) } : {}) };
    }
    if (!dialog || (await guard('link', dialog, report))) win.open(url, contact ? '_self' : '_blank', 'noopener,noreferrer');
  }

  /** A form in a risky email sends what was typed to its address without any link being clicked. */
  async function onSubmit(e: Event) {
    const form = e.target;
    if (stopped || !(form instanceof Element) || !form.closest(site.bodySelector)) return;
    const s = deps.settings();
    if (!s.clickProtection) return;
    if (form.hasAttribute(BYPASS_ATTR)) return form.removeAttribute(BYPASS_ATTR);
    const root = rootFor(form);
    const report = root ? reports.get(site.keyOfRoot(root)) : undefined;
    if (report && report.verdict === 'clear' && !report.notChecked) return;
    stopEvent(e);
    const action = form.getAttribute('action') ?? '';
    const go = await guard('link', { title: 'Wait, this form sends what you typed to', target: safeUrl(action)?.hostname ?? (action || 'an unknown address'), reasons: ['Real companies don’t ask for passwords or card numbers inside an email.'], ...familyChoice(s, report, 'Send anyway', 'sending forms') }, report);
    if (!go) return;
    form.setAttribute(BYPASS_ATTR, '');
    (form as HTMLFormElement).requestSubmit();
  }

  const listener = (e: Event) => void onClick(e as MouseEvent);
  const keyListener = (e: Event) => void onKey(e as KeyboardEvent);
  const submitListener = (e: Event) => void onSubmit(e);
  doc.addEventListener('click', listener, true);
  doc.addEventListener('auxclick', listener, true);
  doc.addEventListener('keydown', keyListener, true);
  doc.addEventListener('submit', submitListener, true);
  const isOurs = (n: Node) => n instanceof Element && (n.hasAttribute(BANNER_ATTR) || n.hasAttribute(BADGE_ATTR) || n.hasAttribute(PEEK_ATTR) || n.hasAttribute(CHIPS_ATTR) || n.hasAttribute('data-unmask-peek-card'));
  const observer = new (win as unknown as { MutationObserver: typeof MutationObserver }).MutationObserver((records) => {
    // Our own banners and badges being added must not trigger another pass. A removal is different:
    // when Gmail redraws a row (it does on hover for emails with an Unsubscribe link) it throws our
    // chip away, and only a new pass can put it back.
    if (records.every((r) => r.removedNodes.length === 0 && [...r.addedNodes].every(isOurs))) return;
    later.schedule();
  });
  observer.observe(doc.body, { childList: true, subtree: true });
  // Belt and braces: pointing at a row checks that it still has its chip. Gmail finishes redrawing a
  // row just after the pointer arrives, so look again a moment later too.
  const hover = (e: Event) => {
    const row = (e.target as Element | null)?.closest?.(`[${ROW_ATTR}]`);
    if (!row || !deps.settings().peekButtons) return;
    if (!row.querySelector(`[${PEEK_ATTR}]`)) later.schedule();
    win.setTimeout(() => { if (!stopped && !row.querySelector(`[${PEEK_ATTR}]`) && row.isConnected) later.schedule(); }, 250);
  };
  doc.addEventListener('mouseover', hover, true);
  void scan();

  return {
    reports,
    scan,
    update(ref, report) {
      const key = messageKey(ref);
      const had = reports.get(key);
      if (stopped || !had) return;
      reports.set(key, report);
      drawBanner(key, report);
      const open = (() => { try { return deps.readState().messages.some((m) => messageKey(m) === key); } catch { return false; } })();
      if (open) void storeVerdict(key, report, site.threadId(doc)).then(() => badgeRows());
    },
    /** The protection list changed: earlier verdicts may be wrong now, so check what is on screen again. */
    recheck() {
      reports.clear();
      failures.clear();
      void scan();
    },
    inboxStatus: () => ({ rows: site.inboxRows?.(doc).length ?? 0, peekButtons: doc.querySelectorAll(`[${PEEK_ATTR}]`).length, peekEnabled: deps.settings().peekButtons !== false }),
    stop() {
      stopped = true;
      later.cancel();
      observer.disconnect();
      doc.removeEventListener('click', listener, true);
      doc.removeEventListener('auxclick', listener, true);
      doc.removeEventListener('keydown', keyListener, true);
      doc.removeEventListener('submit', submitListener, true);
      doc.removeEventListener('mouseover', hover, true);
      doc.querySelectorAll(`[${BANNER_ATTR}], [${BADGE_ATTR}], [${PEEK_ATTR}], [${CHIPS_ATTR}], [data-unmask-peek-card]`).forEach((n) => n.remove());
    },
  };
}
