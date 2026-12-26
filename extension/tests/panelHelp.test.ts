import { act, createElement } from 'react';
import { createRoot } from 'react-dom/client';
const store: Record<string, unknown> = {};
vi.mock('wxt/browser', () => ({ browser: { runtime: { getURL: (p: string) => p }, storage: { local: { get: async (k: string) => (k in store ? { [k]: store[k] } : {}), set: async (o: Record<string, unknown>) => void Object.assign(store, structuredClone(o)), remove: async (k: string) => void delete store[k] }, managed: { get: async () => ({}) }, onChanged: { addListener: () => {}, removeListener: () => {} } } } }));
const { AlreadyDone } = await import('../src/ui/components/AlreadyDone');
const { SettingsLock } = await import('../src/ui/components/FamilySettings');
const { VerdictCard } = await import('../src/ui/components/Overview');
const { COUNTRY_HELP, countryFrom } = await import('../src/data/reporting');
const { HAPPENED } = await import('../src/lib/afterwards');
const { hashPin, cleanCode, newRecoveryCode } = await import('../src/lib/family');
const { DEFAULT_SETTINGS } = await import('../src/lib/settings');
const { analyzeRawEmail } = await import('../src/core/analyze');
const { fixture } = await import('./helpers');
(globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;

async function mount(node: Parameters<ReturnType<typeof createRoot>['render']>[0]) {
  const host = document.createElement('div');
  document.body.append(host);
  await act(async () => createRoot(host).render(node));
  const click = (t: string) => act(async () => [...host.querySelectorAll('button')].find((b) => b.textContent!.includes(t))!.click());
  const type = (v: string) => act(async () => {
    const i = host.querySelector('input')!;
    Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')!.set!.call(i, v);
    i.dispatchEvent(new Event('input', { bubbles: true }));
  });
  return { host, click, type };
}
const until = (f: () => void) => vi.waitFor(async () => { await act(async () => {}); f(); }, 10_000);

it('knows the country from the browser language, and says nothing for others', () => {
  expect(countryFrom(['en-IN', 'en'])).toBe('IN');
  expect(countryFrom(['en', 'fr-FR'])).toBeNull();
  for (const c of Object.values(COUNTRY_HELP)) for (const l of [...c.money, ...c.report]) if (l.url) expect(l.url).toMatch(/^https:/);
});

it('gives steps for what happened, the country’s numbers and the helper', async () => {
  const report = await analyzeRawEmail(fixture('phishing-paypal.eml'));
  const { host, click } = await mount(createElement(AlreadyDone, { report, helper: { name: 'Sam', email: 'sam@example.org', phone: '555 0100' }, onClose: () => {} }));
  for (const h of HAPPENED) expect(host.textContent).toContain(h.label);
  await click('I sent money');
  expect(host.textContent).toContain('Call your bank or payment app at once');
  await act(async () => { const s = host.querySelector('select')!; s.value = 'IN'; s.dispatchEvent(new Event('change', { bubbles: true })); });
  expect(host.querySelector('a[href="tel:1930"]')).not.toBeNull();
  const ask = [...host.querySelectorAll('a')].find((a) => a.textContent!.includes('Tell Sam'))!;
  expect(decodeURIComponent(ask.href)).toContain('I sent money or gift card codes');
  expect(ask.textContent).toContain('555 0100');
});

it('locks the PIN after five wrong tries, and the recovery code opens it', async () => {
  const code = newRecoveryCode();
  const settings = { ...DEFAULT_SETTINGS, familyMode: true, familyPinSalt: 's', familyPinHash: await hashPin('1234', 's'), familyRecoveryHash: await hashPin(cleanCode(code), 's') };
  const onUnlock = vi.fn(), onReset = vi.fn(async () => {});
  const { host, click, type } = await mount(createElement(SettingsLock, { settings, onUnlock, onReset }));
  for (let i = 1; i <= 5; i++) {
    await type('9999');
    await click('Unlock');
    await until(() => expect((store['unmask:pin-tries'] as { count?: number; n?: number } | undefined) && Object.values(store['unmask:pin-tries'] as object)).toContain(i));
  }
  await until(() => expect(host.textContent).toContain('Too many wrong tries'));
  await type('1234');
  await click('Unlock');
  expect(onUnlock).not.toHaveBeenCalled();
  delete store['unmask:pin-tries'];
  await click('Forgot the PIN');
  await type(code.toLowerCase());
  await click('Unlock');
  await until(() => expect(onUnlock).toHaveBeenCalled());
  expect(onReset).toHaveBeenCalled();
}, 30_000);

it('shows the whole sender address, however long the name is', async () => {
  const long = 'service@paypal.com.account-verify.secure-login-center.example-host.top';
  const report = await analyzeRawEmail(`From: "PayPal Service" <${long}>\r\nTo: me@example.org\r\nSubject: Hi\r\n\r\nHello`);
  const { host } = await mount(createElement(VerdictCard, { report }));
  expect(host.textContent).toContain(long);
  expect(host.querySelector('strong')!.textContent).toBe('example-host.top');
});
