import { startProtection, type ProtectSettings } from '../src/lib/gmailProtect';
import { analyzeRawEmail } from '../src/core/analyze';
import { EMPTY_HISTORY } from '../src/analyzers/history';
import { BANNER_ATTR } from '../src/lib/inpage';
import { OUTLOOK_SITE } from '../src/lib/outlookDom';
import { isHeavy } from '../src/lib/remoteAnalyze';
import type { StoredVerdict } from '../src/lib/protect';
import type { GmailMessageRef } from '../src/lib/messages';
import { fixture } from './helpers';

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
async function until(ok: () => boolean, ms = 3000) {
  for (let t = 0; t < ms; t += 20) {
    if (ok()) return;
    await sleep(20);
  }
  throw new Error('timed out');
}
const PHISH = fixture('phishing-paypal.eml');
const CLEAN = ['From: Ann <ann@example.com>', 'To: me@example.com', 'Subject: Lunch', 'Date: Fri, 25 Dec 2026 10:00:00 +0000', 'Message-ID: <x@example.com>', '', 'See you at noon.'].join('\r\n');
const LINK = 'https://paypa1-secure.top/signin';
const ref = (id: string): GmailMessageRef => ({ permId: id, legacyId: null, fromName: '', fromEmail: '', subject: '' });
const dialog = () => document.querySelector('[data-unmask-dialog]')?.shadowRoot ?? null;
const banner = () => document.querySelector(`[${BANNER_ATTR}]`)?.shadowRoot?.textContent ?? '';

describe('ways around the warnings', () => {
  let stop: (() => void) | undefined;
  afterEach(() => {
    stop?.();
    dialog()?.host.remove();
    document.body.innerHTML = '';
  });

  function open(id: string, thread: string, body = `<a id="link" href="${LINK}">Sign in</a>`) {
    document.body.innerHTML = `<h2 data-thread-perm-id="${thread}">s</h2><div data-message-id="#${id}"><div role="button" id="reply" aria-label="Responder">x</div><div><div class="a3s">${body}</div></div></div>`;
  }

  function start(o: { settings?: Partial<ProtectSettings>; fetchRaw?: (r: GmailMessageRef) => Promise<string>; current?: () => string; hidden?: string[] } = {}) {
    const opened: string[] = [];
    let store: Record<string, StoredVerdict> = {};
    let fetches = 0;
    const p = startProtection({
      doc: document,
      win: Object.assign(window, { open: (u: string) => (opened.push(u), null) }) as unknown as Window,
      readState: () => ({ accountIndex: '0', messages: [ref(o.current?.() ?? 'msg-f:1')] }),
      fetchRaw: async (r) => {
        fetches++;
        return { ok: true, raw: await (o.fetchRaw?.(r) ?? PHISH), via: 'test' };
      },
      analyze: (raw) => analyzeRawEmail(raw),
      settings: () => ({ gmailBanner: true, inboxBadges: true, clickProtection: true, senderHistory: false, ...o.settings }),
      loadHistory: async () => EMPTY_HISTORY,
      rememberSender: async () => {},
      loadVerdicts: async () => store,
      saveVerdicts: async (v) => void (store = v),
      loadDismissed: async () => o.hidden ?? [],
      saveDismissed: async (k) => void (o.hidden = k),
      debounceMs: 10,
    });
    stop = p.stop;
    return { p, opened, store: () => store, fetches: () => fetches };
  }
  const fire = (el: Element, type: string, button = 0) => {
    const e = new MouseEvent(type, { bubbles: true, cancelable: true, button });
    el.dispatchEvent(e);
    return e;
  };

  it('stops a middle-click, with no way past it in family mode', async () => {
    open('msg-f:1', 'thread-f:1');
    const { p, opened } = start({ settings: { familyMode: true } });
    await until(() => p.reports.size === 1);
    expect(fire(document.getElementById('link')!, 'auxclick', 1).defaultPrevented).toBe(true);
    await until(() => !!dialog());
    expect(dialog()!.textContent).not.toContain('Open anyway');
    expect(opened).toEqual([]);
  });

  it.each([
    ['a picture map', `<map><area id="link" href="${LINK}"></map>`],
    ['an SVG link', `<svg><a id="link" xlink:href="${LINK}"><text>go</text></a></svg>`],
    ['a link without a scheme', `<a id="link" href="${LINK.slice(6)}">go</a>`],
  ])('warns on %s', async (_, body) => {
    open('msg-f:1', 'thread-f:1', body);
    const { p } = start();
    await until(() => p.reports.size === 1);
    expect(fire(document.getElementById('link')!, 'click').defaultPrevented).toBe(true);
    await until(() => !!dialog());
  });

  it('warns on phone links and forms in a scam', async () => {
    open('msg-f:1', 'thread-f:1', '<a id="tel" href="tel:+18885550142">Call</a><form id="f" action="https://evil.top/x"><input name="p"></form>');
    const { p } = start();
    await until(() => p.reports.size === 1);
    fire(document.getElementById('tel')!, 'click');
    await until(() => !!dialog());
    expect(dialog()!.textContent).toContain('+18885550142');
    dialog()!.host.remove();
    const submit = new Event('submit', { bubbles: true, cancelable: true });
    document.getElementById('f')!.dispatchEvent(submit);
    expect(submit.defaultPrevented).toBe(true);
  });

  it('warns on Reply in other languages', async () => {
    open('msg-f:1', 'thread-f:1');
    const { p } = start();
    await until(() => p.reports.size === 1);
    expect(fire(document.getElementById('reply')!, 'click').defaultPrevented).toBe(true);
    await until(() => !!dialog());
    expect(dialog()!.textContent).toMatch(/Don’t answer/);
  });

  it('holds a click made before the check has finished', async () => {
    open('msg-f:1', 'thread-f:1');
    const { opened } = start({ fetchRaw: async () => (await sleep(300), PHISH) });
    await sleep(50);
    expect(fire(document.getElementById('link')!, 'click').defaultPrevented).toBe(true);
    await until(() => !!dialog());
    expect(opened).toEqual([]);
  });

  it('keeps a slow scam’s verdict off the email opened after it', async () => {
    let current = 'msg-f:1';
    open('msg-f:1', 'thread-f:1');
    const { p, store } = start({ current: () => current, fetchRaw: async (r) => (r.permId === 'msg-f:1' ? (await sleep(300), PHISH) : CLEAN) });
    await sleep(100);
    current = 'msg-f:2';
    open('msg-f:2', 'thread-f:2');
    await until(() => p.reports.size === 2 && Object.keys(store()).length === 2);
    expect(store()['thread-f:1']!.verdict).toBe('high');
    expect(store()['thread-f:2']!.verdict).toBe('clear');
  });

  it('keeps a warning hidden after a reload, with a way to bring it back', async () => {
    open('msg-f:1', 'thread-f:1');
    const o = { hidden: ['msg-f:1'] };
    start(o);
    const text = () => [...document.querySelectorAll('div')].map((d) => d.shadowRoot?.textContent ?? '').join(' ');
    await until(() => text().includes('You hid the warning'));
    [...document.querySelectorAll('div')].flatMap((d) => [...(d.shadowRoot?.querySelectorAll('button') ?? [])]).find((b) => b.textContent === 'Show it')!.click();
    await until(() => !text().includes('You hid the warning'));
    expect(o.hidden).toEqual([]);
  });

  it('says "not checked", and stops asking, when the mail page refuses', async () => {
    open('msg-f:1', 'thread-f:1');
    const { fetches } = start({ fetchRaw: async () => { throw new Error('404'); } });
    await until(() => banner().includes('not checked'));
    for (let i = 0; i < 10; i++) {
      document.body.append(document.createElement('i'));
      await sleep(30);
    }
    expect(fetches()).toBe(1);
  });

  it('is not fooled by an email carrying its own banner', async () => {
    open('msg-f:1', 'thread-f:1', `<div ${BANNER_ATTR}="">All good</div><a id="link" href="${LINK}">x</a>`);
    const { p } = start();
    await until(() => p.reports.size === 1);
    await until(() => Array.from(document.querySelectorAll(`[${BANNER_ATTR}]`)).some((b) => b.shadowRoot?.textContent?.includes('High risk')));
  });
});

describe('Outlook conversations', () => {
  it('uses the selected row, not the first one', () => {
    document.body.innerHTML = '<div role="listbox"><div role="option" data-convid="c0"></div><div role="option" aria-selected="true" data-convid="c1"></div></div><div role="main"></div>';
    expect(OUTLOOK_SITE.threadId(document)).toBe('owa:c1');
    document.querySelector('[aria-selected]')!.removeAttribute('aria-selected');
    expect(OUTLOOK_SITE.threadId(document)).toBeNull();
    document.body.innerHTML = '';
  });
});

it('checks attachments and long emails away from the mail page', () => {
  expect(isHeavy(CLEAN)).toBe(false);
  expect(isHeavy(CLEAN + 'x'.repeat(250_000))).toBe(true);
  expect(isHeavy('Content-Type: application/pdf; name=a.pdf\r\n')).toBe(true);
});
