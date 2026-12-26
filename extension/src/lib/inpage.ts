/**
 * Warnings drawn inside Gmail: the banner above a risky email, the badge in
 * the inbox list, and the "Wait…" dialog before a risky link or reply.
 * Each lives in a shadow root so Gmail's CSS can't break it and ours can't
 * leak into Gmail. Built with createElement/textContent only: Gmail enforces
 * Trusted Types, and email-derived text must never become HTML.
 */
import type { Finding, Verdict } from '../core/types';

export const BANNER_ATTR = 'data-unmask-banner';
export const BADGE_ATTR = 'data-unmask-badge';
const DIALOG_ID = 'unmask-dialog-host';
/** On a host whose surroundings are dark (Gmail and Outlook dark themes don't follow the system setting). */
const DARK_ATTR = 'data-dark';

const LABEL = { high: 'High risk', suspicious: 'Suspicious', clear: 'No red flags' } as const;

/** Text is at least 4.5:1 and borders and buttons at least 3:1 on every background here, light and dark. */
const BASE_CSS = `
:host { all: initial; --bg: #fff; --bg2: #f1f3f4; --tx: #202124; --tx2: #5a5e63; --line: #80868b; --go: #1a73e8; --on-go: #fff; --ask: #137333; --ask-bg: #e6f4ea;
  --v-bg: #f1f3f4; --v-line: #80868b; --v-tx: #202124; }
:host([data-v="high"]) { --v-bg: #fdecea; --v-line: #d93025; --v-tx: #a50e0e; }
:host([data-v="suspicious"]) { --v-bg: #fef7e0; --v-line: #b06f00; --v-tx: #7a4800; }
:host([data-v="clear"]) { --v-bg: #e6f4ea; --v-line: #1e8e3e; --v-tx: #0d652d; }
:host([data-dark]) { --bg: #292a2d; --bg2: #3c4043; --tx: #e8eaed; --tx2: #bdc1c6; --line: #9aa0a6; --go: #8ab4f8; --on-go: #202124; --ask: #81c995; --ask-bg: #1e3a26; --v-bg: #303134; --v-line: #9aa0a6; --v-tx: #e8eaed; }
:host([data-dark][data-v="high"]) { --v-bg: #3c1f1d; --v-line: #f28b82; --v-tx: #f6aea9; }
:host([data-dark][data-v="suspicious"]) { --v-bg: #3a2f14; --v-line: #fdd663; --v-tx: #fdd663; }
:host([data-dark][data-v="clear"]) { --v-bg: #1e3a26; --v-line: #81c995; --v-tx: #a8dab5; }
* { box-sizing: border-box; font-family: 'Google Sans', Roboto, system-ui, sans-serif; }
button { cursor: pointer; }
button:focus-visible, a:focus-visible, [tabindex]:focus-visible { outline: 3px solid var(--go); outline-offset: 2px; }
.sr { position: absolute; width: 1px; height: 1px; overflow: hidden; clip-path: inset(50%); white-space: nowrap; }
@media (forced-colors: active) { .b, .d, .c, .g, .p, button, a { border: 1px solid ButtonBorder !important; } }
@media (prefers-reduced-motion: reduce) { * { animation: none !important; transition: none !important; } }
`;

let zoom = 1;
/** Larger text in Unmask's own banners and dialogs, following the setting in the panel. */
export function setInPageTextSize(large: boolean): void {
  zoom = large ? 1.3 : 1;
}

function el<K extends keyof HTMLElementTagNameMap>(doc: Document, tag: K, props: { className?: string; text?: string; title?: string } = {}, ...children: Node[]): HTMLElementTagNameMap[K] {
  const node = doc.createElement(tag);
  if (props.className) node.className = props.className;
  if (props.text !== undefined) node.textContent = props.text;
  if (props.title) node.title = props.title;
  node.append(...children);
  return node;
}

function host(doc: Document, attr: string, css: string, opts: { verdict?: Verdict; closed?: boolean } = {}): { host: HTMLElement; root: ShadowRoot } {
  const h = doc.createElement('div');
  h.setAttribute(attr, '');
  // Unmask is in English, whatever the language and direction of the mailbox around it.
  h.lang = 'en';
  h.dir = 'ltr';
  if (opts.verdict) h.setAttribute('data-v', opts.verdict);
  const root = h.attachShadow({ mode: opts.closed ? 'closed' : 'open' });
  root.append(el(doc, 'style', { text: `${BASE_CSS}.z { zoom: ${zoom}; }${css}` }));
  return { host: h, root };
}

/** Makes one of our elements match a dark page. Call once it is in the page. */
export function matchPageTheme(h: HTMLElement): void {
  const view = h.ownerDocument.defaultView;
  if (!view) return;
  for (let e: Element | null = h.parentElement; e; e = e.parentElement) {
    const m = view.getComputedStyle(e).backgroundColor.match(/^rgba?\((\d+)[, ]+(\d+)[, ]+(\d+)(?:[,/ ]+([\d.]+))?/);
    if (!m || (m[4] !== undefined && Number(m[4]) < 0.5)) continue;
    const light = (0.299 * Number(m[1]) + 0.587 * Number(m[2]) + 0.114 * Number(m[3])) / 255;
    h.toggleAttribute(DARK_ATTR, light < 0.4);
    return;
  }
}

/** The top reasons, worded for the banner. */
export function topReasons(findings: Finding[], max = 3): string[] {
  return findings.filter((f) => f.points > 0 && f.severity !== 'info').slice(0, max).map((f) => f.title);
}

export interface BannerOptions {
  verdict: Verdict;
  /** Plain-language one-liner, e.g. "This email looks like a scam." */
  headline?: string;
  score: number;
  reasons: string[];
  /** What to do now, for this kind of scam. */
  action?: string;
  /** The verdict's name; defaults to the usual one. */
  label?: string;
  /** "Ask Sam": writes to the person the user trusts. */
  ask?: { label: string; href: string };
  /** What the organisation wants people to do, e.g. "Forward it to security@acme.com". */
  org?: { text: string; url: string };
  onOpenPanel?: () => void;
  onDismiss?: () => void;
}

export function createBanner(doc: Document, opts: BannerOptions): HTMLElement {
  const { host: h, root } = host(
    doc,
    BANNER_ATTR,
    `.b { margin: 8px 0 12px; padding: 10px 12px; border-radius: 8px; background: var(--v-bg); border: 1px solid var(--v-line); border-left-width: 4px; color: var(--tx); font-size: 13px; line-height: 1.45; }
     .t { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; font-weight: 600; color: var(--v-tx); font-size: 14px; }
     .s { margin-left: auto; font-weight: 500; font-size: 12px; }
     .h { margin-top: 4px; font-weight: 500; }
     ul { margin: 6px 0 0; padding-left: 18px; }
     li { margin: 2px 0; }
     .w { margin: 8px 0 0; }
     .a { margin-top: 8px; display: flex; flex-wrap: wrap; gap: 8px; }
     .a button, .a a { min-height: 28px; border: 1px solid var(--v-line); background: var(--bg); color: var(--v-tx); border-radius: 6px; padding: 4px 10px; font-size: 12px; font-weight: 500; text-decoration: none; display: inline-flex; align-items: center; }
     .a button.x { border-color: transparent; background: transparent; color: var(--tx2); }`,
    { verdict: opts.verdict },
  );
  const icon = opts.verdict === 'clear' ? '✓' : '⚠';
  const mark = el(doc, 'span', { text: `${icon} ` });
  mark.setAttribute('aria-hidden', 'true');
  const label = opts.label ?? LABEL[opts.verdict];
  const title = el(doc, 'div', { className: 't' }, el(doc, 'span', {}, mark, doc.createTextNode(`Unmask: ${label}`)), el(doc, 'span', { className: 's', text: `risk ${opts.score}/100` }));
  const headline = opts.headline ? [el(doc, 'div', { className: 'h', text: opts.headline })] : [];
  const list = el(doc, 'ul', {}, ...opts.reasons.map((r) => el(doc, 'li', { text: r })));
  const what = opts.action ? [el(doc, 'p', { className: 'w' }, el(doc, 'strong', { text: 'What to do: ' }), doc.createTextNode(opts.action))] : [];
  if (opts.org?.text) {
    const p = el(doc, 'p', { className: 'w', text: opts.org.text });
    if (opts.org.url) {
      const a = el(doc, 'a', { text: 'Get help' });
      a.href = opts.org.url;
      a.target = '_blank';
      a.rel = 'noopener noreferrer';
      p.append(' ', a);
    }
    what.push(p);
  }
  const actions = el(doc, 'div', { className: 'a' });
  if (opts.ask) {
    const a = el(doc, 'a', { text: opts.ask.label });
    a.href = opts.ask.href;
    a.target = '_blank';
    a.rel = 'noopener noreferrer';
    actions.append(a);
  }
  if (opts.onOpenPanel) {
    const b = el(doc, 'button', { text: 'See why' });
    b.addEventListener('click', opts.onOpenPanel);
    actions.append(b);
  }
  const box = el(doc, 'div', { className: 'b z' }, title, ...headline, ...(opts.reasons.length ? [list] : []), ...what);
  if (opts.onDismiss) {
    const b = el(doc, 'button', { className: 'x', text: 'Hide' });
    b.setAttribute('aria-label', 'Hide this warning');
    b.addEventListener('click', () => {
      h.remove();
      opts.onDismiss?.();
    });
    actions.append(b);
  }
  if (actions.childElementCount) box.append(actions);
  // Spoken when it appears: people who can't see the colour must not miss it.
  box.setAttribute('role', opts.verdict === 'high' ? 'alert' : 'status');
  root.append(box);
  return h;
}

/** A quiet grey line above an email Unmask could not check. Without it, "not checked" looks the same as "fine". */
export function createNotCheckedStrip(doc: Document, opts: { reason: string; onRetry?: () => void; lead?: string; end?: string; button?: string }): HTMLElement {
  const { host: h, root } = host(
    doc,
    BANNER_ATTR,
    `.b { margin: 8px 0 12px; padding: 8px 12px; border-radius: 8px; background: var(--v-bg); border: 1px solid var(--v-line); color: var(--tx); font-size: 13px; line-height: 1.45; display: flex; flex-wrap: wrap; align-items: center; gap: 10px; }
     .b span { flex: 1 1 200px; }
     button { min-height: 28px; border: 1px solid var(--v-line); background: var(--bg); color: var(--tx); border-radius: 6px; padding: 4px 10px; font-size: 12px; font-weight: 500; }`,
  );
  const box = el(doc, 'div', { className: 'b z' }, el(doc, 'span', { text: `Unmask: ${opts.lead ?? 'not checked.'} ${opts.reason} ${opts.end ?? 'That doesn’t mean it is safe.'}`.trim() }));
  box.setAttribute('role', 'status');
  if (opts.onRetry) {
    const b = el(doc, 'button', { text: opts.button ?? 'Try again' });
    b.addEventListener('click', opts.onRetry);
    box.append(b);
  }
  root.append(box);
  return h;
}

export function createBadge(doc: Document, verdict: Exclude<Verdict, 'clear'>, reasons: string[]): HTMLElement {
  const { host: h, root } = host(
    doc,
    BADGE_ATTR,
    `.g { display: inline-block; margin: 0 6px 0 4px; padding: 0 6px; border-radius: 9px; font-size: 11px; line-height: 17px; font-weight: 600; white-space: nowrap; vertical-align: middle;
          background: var(--v-bg); color: var(--v-tx); border: 1px solid var(--v-line); }`,
    { verdict },
  );
  h.style.display = 'inline-block';
  const badge = el(doc, 'span', { className: 'g', text: `⚠ ${LABEL[verdict]}`, title: `Unmask: ${LABEL[verdict]}\n${reasons.map((r) => `• ${r}`).join('\n')}` });
  badge.setAttribute('role', 'img');
  badge.setAttribute('aria-label', `Unmask: ${LABEL[verdict]}. ${reasons.join('. ')}`);
  root.append(badge);
  return h;
}

export interface DialogOptions {
  title: string;
  /** Shown large and monospaced, e.g. the real destination host. */
  target?: string;
  reasons: string[];
  /** Left out in family mode on High risk emails: there is no way past the warning. */
  proceedLabel?: string;
  cancelLabel?: string;
  /** A link button, such as "Ask Sam". Closes the dialog when used. */
  ask?: { label: string; href: string };
  /** A line under the reasons, e.g. why there is no "Open anyway". */
  note?: string;
  /** "Preview safely": loads a picture of the page, taken in a sandbox browser, not this one. */
  preview?: () => Promise<{ image: string; caption: string } | { error: string; link?: string }>;
  /**
   * For pages that may fight back (a fake sign-in page): the dialog can't be reached by the page's own
   * code, only real clicks count, and it comes back if the page removes it.
   */
  hostile?: boolean;
}

/** Closes dialogs that were replaced by a newer one, so their caller isn't left waiting. */
let closeCurrent: (() => void) | null = null;

/** A modal over the page. Resolves true when the user chooses to continue. Escape and the backdrop cancel. */
export function confirmDialog(doc: Document, opts: DialogOptions): Promise<boolean> {
  closeCurrent?.();
  doc.getElementById(DIALOG_ID)?.remove();
  const { host: h, root } = host(
    doc,
    'data-unmask-dialog',
    `.bg { position: fixed; inset: 0; width: 100vw; height: 100vh; max-width: none; max-height: none; margin: 0; border: 0; z-index: 2147483646; background: rgba(32,33,36,.6); display: flex; align-items: center; justify-content: center; padding: 12px; }
     .bg::backdrop { background: transparent; }
     .d { width: min(460px, 100%); max-height: 100%; overflow: auto; background: var(--bg); color: var(--tx); border-radius: 12px; padding: 20px 22px; box-shadow: 0 12px 40px rgba(0,0,0,.35); border-top: 5px solid #d93025; }
     h2 { margin: 0 0 6px; font-size: 18px; font-weight: 600; }
     .tg { margin: 8px 0 10px; padding: 8px 10px; background: var(--v-bg); border-radius: 6px; font: 600 14px ui-monospace, Menlo, monospace; color: var(--v-tx); word-break: break-all; }
     ul { margin: 8px 0 0; padding-left: 18px; font-size: 13px; line-height: 1.45; color: var(--tx); }
     .a { margin-top: 18px; display: flex; flex-wrap: wrap; gap: 8px; justify-content: flex-end; }
     .a button, .a .ask { min-height: 32px; border-radius: 6px; padding: 7px 14px; font-size: 13px; font-weight: 600; border: 1px solid var(--line); background: var(--bg); color: var(--tx); }
     .a .safe { background: var(--go); border-color: var(--go); color: var(--on-go); }
     .a .ask { border-color: var(--ask); background: var(--ask-bg); color: var(--ask); text-decoration: none; }
     .n { margin: 10px 0 0; font-size: 12px; color: var(--tx2); }
     .f { margin-top: 10px; font-size: 11px; color: var(--tx2); }
     .pv { margin-top: 12px; }
     .pv button { min-height: 28px; border-radius: 6px; padding: 6px 12px; font-size: 12px; font-weight: 600; border: 1px solid var(--line); background: var(--bg2); color: var(--tx); }
     .pv img { display: block; width: 100%; max-height: 260px; object-fit: cover; object-position: top; border: 1px solid var(--line); border-radius: 8px; margin-top: 8px; }
     .pv p { margin: 6px 0 0; font-size: 12px; color: var(--tx2); }
     .pv a { color: var(--go); }`,
    { verdict: 'high', closed: opts.hostile },
  );
  h.id = DIALOG_ID;
  const before = doc.activeElement as HTMLElement | null;
  return new Promise((resolve) => {
    let open = true;
    const real = (e: Event) => !opts.hostile || e.isTrusted;
    const done = (v: boolean) => {
      if (!open) return;
      open = false;
      closeCurrent = null;
      guard?.disconnect();
      doc.removeEventListener('keydown', onKey, true);
      h.remove();
      // Back to where the person was, so a keyboard or screen-reader user isn't sent to the top of the page.
      if (before?.isConnected) before.focus?.({ preventScroll: true });
      resolve(v);
    };
    closeCurrent = () => done(false);
    const onKey = (e: KeyboardEvent) => {
      if (e.key !== 'Escape' || !real(e)) return;
      e.preventDefault();
      e.stopPropagation();
      done(false);
    };
    const cancel = el(doc, 'button', { className: 'safe', text: opts.cancelLabel ?? 'Go back' });
    cancel.addEventListener('click', (e) => real(e) && done(false));
    const buttons: HTMLElement[] = [];
    if (opts.proceedLabel) {
      const go = el(doc, 'button', { text: opts.proceedLabel });
      go.addEventListener('click', (e) => real(e) && done(true));
      buttons.push(go);
    }
    if (opts.ask) {
      const ask = el(doc, 'a', { className: 'ask', text: opts.ask.label });
      ask.href = opts.ask.href;
      ask.target = '_blank';
      ask.rel = 'noopener noreferrer';
      ask.addEventListener('click', () => done(false));
      buttons.push(ask);
    }
    const previewBox: HTMLElement[] = [];
    if (opts.preview) {
      const load = opts.preview;
      const box = el(doc, 'div', { className: 'pv' });
      const btn = el(doc, 'button', { text: 'Preview the page safely' });
      const info = el(doc, 'p', { text: 'Opens it in urlscan.io’s sandbox browser, privately, not in yours. Takes up to a minute.' });
      info.setAttribute('role', 'status');
      btn.addEventListener('click', () => {
        btn.remove();
        info.textContent = 'Opening it in the sandbox…';
        void load().then((r) => {
          if ('image' in r) {
            const img = el(doc, 'img');
            img.alt = 'Screenshot of the page, taken in a sandbox';
            img.src = r.image;
            box.insertBefore(img, info);
            info.textContent = r.caption;
          } else {
            info.textContent = r.error;
            if (r.link) {
              const a = el(doc, 'a', { text: ' Open the report' });
              a.href = r.link;
              a.target = '_blank';
              a.rel = 'noopener noreferrer';
              info.append(a);
            }
          }
        });
      });
      box.append(btn, info);
      previewBox.push(box);
    }
    const heading = el(doc, 'h2', { text: opts.title });
    heading.id = 'title';
    const why = el(
      doc,
      'div',
      {},
      ...(opts.target ? [el(doc, 'div', { className: 'tg', text: opts.target })] : []),
      ...(opts.reasons.length ? [el(doc, 'ul', {}, ...opts.reasons.map((r) => el(doc, 'li', { text: r })))] : []),
      ...(opts.note ? [el(doc, 'p', { className: 'n', text: opts.note })] : []),
    );
    why.id = 'why';
    const card = el(doc, 'div', { className: 'd z' }, heading, why, ...previewBox, el(doc, 'div', { className: 'a' }, ...buttons, cancel), el(doc, 'div', { className: 'f', text: 'Unmask · checked on your device' }));
    // The browser's own modal dialog keeps the keyboard inside and hides the page behind it from screen readers.
    const bg = el(doc, 'dialog', { className: 'bg' }, card);
    bg.setAttribute('role', 'alertdialog');
    bg.setAttribute('aria-modal', 'true');
    bg.setAttribute('aria-labelledby', 'title');
    bg.setAttribute('aria-describedby', 'why');
    bg.addEventListener('click', (e) => {
      if (e.target === bg && real(e)) done(false);
    });
    bg.addEventListener('cancel', (e) => {
      e.preventDefault();
      done(false);
    });
    // Gmail's single-key shortcuts must not act on the email behind the dialog.
    h.addEventListener('keydown', (e) => e.stopPropagation());
    root.append(bg);
    const show = () => {
      (opts.hostile ? doc.documentElement : (doc.body ?? doc.documentElement)).append(h);
      matchPageTheme(h);
      bg.removeAttribute('open');
      try {
        bg.showModal();
      } catch {
        bg.setAttribute('open', '');
      }
      cancel.focus();
    };
    let again = 0;
    const guard = opts.hostile
      ? new MutationObserver(() => {
          if (open && !h.isConnected && again++ < 50) show();
        })
      : null;
    guard?.observe(doc.documentElement, { childList: true, subtree: true });
    doc.addEventListener('keydown', onKey, true);
    show();
  });
}

export const PEEK_ATTR = 'data-unmask-peek';
const PEEK_CARD_ID = 'unmask-peek-card';

/** The small "Peek" pill on an inbox row. Swallows its own clicks so Gmail doesn't open the email. */
export function createPeekButton(doc: Document, onPeek: () => void, about = ''): HTMLElement {
  const { host: h, root } = host(
    doc,
    PEEK_ATTR,
    `.p { position: relative; display: inline-block; margin: 0 4px; padding: 0 7px; border-radius: 9px; font-size: 11px; line-height: 17px; font-weight: 500; white-space: nowrap; vertical-align: middle;
          background: var(--bg2); color: var(--tx); border: 1px solid var(--line); cursor: pointer; }
     .p::after { content: ''; position: absolute; inset: -4px; }
     .p:hover { border-color: var(--go); color: var(--go); }`,
  );
  h.style.display = 'inline-block';
  const b = el(doc, 'button', { className: 'p', text: '👁 Peek', title: 'Check this email without opening it (Unmask). Images and trackers stay blocked.' });
  b.setAttribute('aria-label', `Peek${about ? ` at ${about}` : ''}: check this email without opening it`);
  root.append(b);
  // Stop every pointer event at our element: the row underneath opens the email on click. Enter and Space too.
  for (const type of ['mousedown', 'mouseup', 'click', 'dblclick', 'pointerdown', 'pointerup', 'auxclick', 'keydown', 'keyup', 'keypress']) {
    h.addEventListener(type, (e) => {
      if (type.startsWith('key') && !/^(Enter| )$/.test((e as KeyboardEvent).key)) return;
      e.stopPropagation();
      if (type === 'click') {
        e.preventDefault();
        onPeek();
      }
    });
  }
  return h;
}

export interface PeekCardData {
  state: 'loading' | 'done' | 'error';
  subject?: string;
  from?: string;
  verdict?: Verdict;
  score?: number;
  headline?: string;
  reasons?: string[];
  /** What to do now. */
  action?: string;
  /** Exact facts about trackers in the email and what loaded (nothing). */
  privacy?: string[];
  /** Verdict name, e.g. "Low risk"; defaults to the palette label. */
  label?: string;
  /** True when Unmask couldn't read the email: neither a tick nor a score belongs on it. */
  notChecked?: boolean;
  preview?: string;
  error?: string;
  onReadSafely?: () => void;
}

interface PeekCard { host: HTMLElement; body: HTMLElement; close: () => void; before: Element | null }
let peekCard: PeekCard | null = null;

/** The floating Peek result. Calling it again updates the same card; Escape or Close removes it. */
export function showPeekCard(doc: Document, data: PeekCardData): () => void {
  if (!peekCard?.host.isConnected || peekCard.host.ownerDocument !== doc) peekCard = openPeekCard(doc);
  const { host: h, body, close } = peekCard;
  h.setAttribute('data-v', data.verdict && !data.notChecked ? data.verdict : 'none');
  const x = el(doc, 'button', { className: 'x', text: '×', title: 'Close' });
  x.setAttribute('aria-label', 'Close');
  x.addEventListener('click', close);
  const gap = () => el(doc, 'span', { className: 's' });
  const title =
    data.state === 'loading'
      ? el(doc, 'div', { className: 't' }, el(doc, 'span', { className: 'spin' }), el(doc, 'span', { text: 'Unmask is checking this email…' }), gap(), x)
      : data.state === 'error'
        ? el(doc, 'div', { className: 't' }, el(doc, 'span', { text: 'Unmask could not check this email' }), gap(), x)
        : el(doc, 'div', { className: 't' }, el(doc, 'span', { text: `${data.notChecked ? '?' : data.verdict === 'clear' ? '✓' : '⚠'} ${data.label ?? LABEL[data.verdict ?? 'clear']}` }), data.notChecked ? gap() : el(doc, 'span', { className: 's', text: `risk ${data.score}/100` }), x);
  title.setAttribute('role', 'status');
  const parts: Node[] = [title];
  if (data.from || data.subject) parts.push(el(doc, 'div', { className: 'm' }, el(doc, 'b', { text: data.subject || '(no subject)' }), doc.createElement('br'), doc.createTextNode(data.from ?? '')));
  if (data.state === 'error') parts.push(el(doc, 'div', { className: 'm', text: data.error ?? '' }));
  if (data.state === 'done') {
    if (data.headline) parts.push(el(doc, 'div', { className: 'h', text: data.headline }));
    if (data.reasons?.length) parts.push(el(doc, 'ul', {}, ...data.reasons.map((r) => el(doc, 'li', { text: r }))));
    if (data.action) parts.push(el(doc, 'p', { className: 'w', text: data.action }));
    if (data.privacy?.length) parts.push(el(doc, 'div', { className: 'pl', text: 'Trackers' }), el(doc, 'ul', { className: 'pr' }, ...data.privacy.map((l) => el(doc, 'li', { text: l }))));
    const preview = el(doc, 'div', { className: 'pv', text: data.preview || '(no text)' });
    preview.tabIndex = 0;
    preview.setAttribute('role', 'region');
    preview.setAttribute('aria-label', 'Text preview');
    parts.push(el(doc, 'div', { className: 'pl', text: 'Text preview (no images were loaded)' }), preview);
    const actions = el(doc, 'div', { className: 'a' });
    if (data.onReadSafely) {
      const go = el(doc, 'button', { className: 'go', text: 'Read it safely in Unmask' });
      go.addEventListener('click', () => {
        data.onReadSafely?.();
        close();
      });
      actions.append(go);
    }
    const done = el(doc, 'button', { text: 'Close' });
    done.addEventListener('click', close);
    actions.append(done);
    parts.push(actions, el(doc, 'div', { className: 'f', text: '✓ Not opened in Gmail. Unmask read only the email’s text; none of its images or links were loaded.' }));
  }
  const hadFocus = h.shadowRoot?.activeElement;
  body.replaceChildren(...parts);
  if (hadFocus && hadFocus !== body) body.focus();
  return close;
}

function openPeekCard(doc: Document): PeekCard {
  doc.getElementById(PEEK_CARD_ID)?.remove();
  const { host: h, root } = host(
    doc,
    'data-unmask-peek-card',
    `.c { position: fixed; top: 76px; right: 24px; z-index: 2147483645; width: min(400px, calc(100vw - 48px)); max-height: calc(100vh - 110px); overflow: auto;
          background: var(--bg); color: var(--tx); border-radius: 12px; box-shadow: 0 12px 40px rgba(0,0,0,.28); border: 1px solid var(--line); border-top: 5px solid var(--v-line); padding: 14px 16px; font-size: 13px; line-height: 1.45; }
     .c:focus { outline: none; }
     .t { display: flex; align-items: center; gap: 8px; font-weight: 600; color: var(--v-tx); font-size: 14px; }
     .s { margin-left: auto; font-size: 12px; font-weight: 500; }
     .x { border: 0; background: transparent; font-size: 20px; line-height: 1; color: var(--tx2); min-width: 28px; min-height: 28px; }
     .m { margin-top: 8px; color: var(--tx2); font-size: 12px; word-break: break-word; }
     .m b { color: var(--tx); font-weight: 600; }
     .h { margin-top: 10px; font-weight: 600; font-size: 14px; color: var(--v-tx); }
     .w { margin: 8px 0 0; font-weight: 500; }
     ul { margin: 6px 0 0; padding-left: 18px; }
     .pv { margin-top: 10px; padding: 8px 10px; background: var(--bg2); border-radius: 8px; max-height: 150px; overflow: auto; white-space: pre-wrap; color: var(--tx); font-size: 12px; }
     .pr { margin: 4px 0 0; padding-left: 18px; color: var(--tx); font-size: 12px; }
     .pl { margin-top: 10px; font-size: 11px; font-weight: 600; color: var(--tx2); }
     .a { margin-top: 12px; display: flex; gap: 8px; flex-wrap: wrap; }
     .a button { min-height: 30px; border-radius: 6px; padding: 6px 12px; font-size: 12.5px; font-weight: 600; border: 1px solid var(--line); background: var(--bg); color: var(--tx); }
     .a .go { background: var(--go); border-color: var(--go); color: var(--on-go); }
     .f { margin-top: 10px; font-size: 11px; color: var(--ask); }
     .spin { width: 14px; height: 14px; border: 2px solid var(--line); border-top-color: var(--go); border-radius: 50%; animation: r .8s linear infinite; }
     @keyframes r { to { transform: rotate(360deg); } }`,
  );
  h.id = PEEK_CARD_ID;
  const before = doc.activeElement;
  const body = el(doc, 'div', { className: 'c z' });
  body.setAttribute('role', 'dialog');
  body.setAttribute('aria-label', 'Unmask peek');
  body.tabIndex = -1;
  const onKey = (e: KeyboardEvent) => {
    if (e.key !== 'Escape' || doc.getElementById(DIALOG_ID)) return;
    e.stopPropagation();
    close();
  };
  const close = () => {
    if (!h.isConnected) return;
    h.remove();
    doc.removeEventListener('keydown', onKey, true);
    peekCard = null;
    if (before instanceof HTMLElement && before.isConnected) (before.shadowRoot?.querySelector<HTMLElement>('button') ?? before).focus({ preventScroll: true });
  };
  h.addEventListener('keydown', (e) => e.stopPropagation());
  root.append(body);
  doc.addEventListener('keydown', onKey, true);
  (doc.body ?? doc.documentElement).append(h);
  matchPageTheme(h);
  body.focus({ preventScroll: true });
  return { host: h, body, close, before };
}
