import { afterEach, describe, expect, it } from 'vitest';
import { analyzeRawEmail } from '../src/core/analyze';
import { confirmDialog, createBanner, createPeekButton, matchPageTheme, showPeekCard } from '../src/lib/inpage';
import { afterWrongPin, askHelperLink, familyBlocks, hashPin, newRecoveryCode, pinMatches } from '../src/lib/family';
import { buildOutlookRaw, readOutlookState, reportInOutlook } from '../src/lib/outlookDom';
import { plainSummary } from '../src/core/plain';
import { fixture } from './helpers';

afterEach(() => (document.body.innerHTML = ''));

describe('warnings work without a mouse or good eyesight', () => {
  it('announces a High risk banner and says what to do', () => {
    const b = createBanner(document, { verdict: 'high', score: 90, reasons: ['x'], action: 'Don’t reply.', ask: { label: 'Ask Sam', href: 'mailto:sam@example.org' }, onDismiss: () => {} });
    const box = b.shadowRoot!.querySelector('.b')!;
    expect(box.getAttribute('role')).toBe('alert');
    expect(box.textContent).toContain('What to do: Don’t reply.');
    expect(b.shadowRoot!.querySelector('a')!.textContent).toBe('Ask Sam');
  });
  it('is a named alert dialog that gives the focus back', async () => {
    const before = document.createElement('button');
    document.body.append(before);
    before.focus();
    const answer = confirmDialog(document, { title: 'Wait', target: 'evil.top', reasons: ['r'], proceedLabel: 'Open anyway' });
    const root = document.querySelector('[data-unmask-dialog]')!.shadowRoot!;
    const d = root.querySelector('dialog')!;
    expect(d.getAttribute('role')).toBe('alertdialog');
    expect(root.getElementById(d.getAttribute('aria-labelledby')!)!.textContent).toBe('Wait');
    expect(root.getElementById(d.getAttribute('aria-describedby')!)!.textContent).toContain('evil.top');
    document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }));
    expect(await answer).toBe(false);
    expect(document.activeElement).toBe(before);
  });
  it('keeps a fake sign-in page from closing or pressing the warning', async () => {
    let settled: boolean | null = null;
    void confirmDialog(document, { title: 'Fake', reasons: [], proceedLabel: 'I trust this site', hostile: true }).then((v) => (settled = v));
    const h = document.querySelector('[data-unmask-dialog]')!;
    expect(h.shadowRoot).toBeNull();
    h.remove();
    document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }));
    await new Promise((r) => setTimeout(r, 20));
    expect(document.querySelector('[data-unmask-dialog]')).not.toBeNull();
    expect(settled).toBeNull();
  });
  it('follows a dark page', () => {
    document.body.innerHTML = '<div style="background-color: rgb(20, 20, 20)"><p></p></div>';
    const b = createBanner(document, { verdict: 'high', score: 90, reasons: [] });
    document.querySelector('p')!.append(b);
    matchPageTheme(b);
    expect(b.hasAttribute('data-dark')).toBe(true);
  });
  it('names the email on the Peek button, and never ticks an email it could not read', () => {
    const p = createPeekButton(document, () => {}, 'Ann, Lunch');
    expect(p.shadowRoot!.querySelector('button')!.getAttribute('aria-label')).toMatch(/^Peek at Ann, Lunch/);
    const close = showPeekCard(document, { state: 'done', verdict: 'clear', score: 0, label: 'Not checked', notChecked: true });
    const t = document.querySelector('[data-unmask-peek-card]')!.shadowRoot!.querySelector('.t')!.textContent!;
    expect(t).toContain('? Not checked');
    expect(t).not.toMatch(/✓|risk 0/);
    close();
  });
});

const owa = (header: string, body = '<p>Hi</p>') => `<div role="main"><div role="heading" aria-level="2">Subject</div><div class="item">${header}<div><div class="rps_1">${body}</div></div></div></div>`;
describe('Outlook on the web', () => {
  it('takes the real address, not one written into the name, and never a recipient', () => {
    document.body.innerHTML = owa('<div><button title="ceo@bank.com &lt;x@evil.top&gt;">Boss</button></div>');
    expect(readOutlookState(document).messages[0]!.fromEmail).toBe('x@evil.top');
    document.body.innerHTML = owa('<div aria-label="To: me@example.org"><span title="me@example.org">Me</span></div><div><span title="ann@acme.com">Ann</span></div>');
    expect(readOutlookState(document).messages[0]!.fromEmail).toBe('ann@acme.com');
  });
  it('says attached files were not opened, and judges their names', async () => {
    document.body.innerHTML = owa('<div><span title="ann@acme.com">Ann</span></div><div role="option" aria-label="invoice.exe Open 2 MB"></div>');
    const r = await analyzeRawEmail(buildOutlookRaw(document, readOutlookState(document).messages[0]!)!);
    expect(r.unchecked?.join(' ')).toContain('invoice.exe');
    expect(r.findings.map((f) => f.id)).toContain('risky-file-name');
    expect(plainSummary(r).action).toMatch(/Don’t open/);
  });
  it('presses Outlook’s own Report button, or says where it is', () => {
    expect(reportInOutlook(document).ok).toBe(false);
    document.body.innerHTML = '<button aria-label="Report">Report</button>';
    let clicked = 0;
    document.querySelector('button')!.addEventListener('click', () => clicked++);
    expect(reportInOutlook(document).ok).toBe(true);
    expect(clicked).toBe(1);
  });
});

describe('family mode', () => {
  it('opens the message to the helper where the person reads mail, and never claims they did not click', async () => {
    const r = await analyzeRawEmail(fixture('phishing-paypal.eml'));
    const helper = { name: 'Sam', email: 'sam@example.org' };
    expect(askHelperLink(helper, r, { app: 'gmail', account: '1' })).toMatch(/^https:\/\/mail\.google\.com\/mail\/u\/1\/\?view=cm/);
    expect(askHelperLink(helper, r, { app: 'outlook', origin: 'https://outlook.live.com' })).toMatch(/^https:\/\/outlook\.live\.com\/mail\/deeplink\/compose\?to=/);
    expect(decodeURIComponent(askHelperLink(helper, r))).not.toContain('haven’t clicked');
  });
  it('also blocks a Suspicious email whose sender could not be verified', async () => {
    const r = await analyzeRawEmail(fixture('phishing-paypal.eml'));
    expect(familyBlocks({ familyMode: true }, { ...r, verdict: 'suspicious', auth: { ...r.auth, raw: null } })).toBe(true);
    expect(familyBlocks({ familyMode: true }, { ...r, verdict: 'suspicious', auth: { ...r.auth, raw: 'x' } })).toBe(false);
  });
  it('keeps old PINs working, slows guessing and offers a recovery code', async () => {
    const old = Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode('ab:2580'))), (b) => b.toString(16).padStart(2, '0')).join('');
    expect(await pinMatches('2580', 'ab', old)).toBe(true);
    expect(await hashPin('2580', 'ab')).toMatch(/^pbkdf2:/);
    let t = afterWrongPin(undefined, 0);
    for (let i = 0; i < 3; i++) t = afterWrongPin(t, 0);
    expect(t.until).toBe(0);
    expect(afterWrongPin(t, 0).until).toBe(60_000);
    expect(afterWrongPin({ count: 40, until: 0 }, 0).until).toBe(3_600_000);
    expect(newRecoveryCode()).toMatch(/^[A-Z2-9]{4}-[A-Z2-9]{4}$/);
  });
});
