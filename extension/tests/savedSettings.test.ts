import { act, createElement } from 'react';
import { createRoot } from 'react-dom/client';
const store: Record<string, unknown> = {};
vi.mock('wxt/browser', () => ({ browser: { storage: { local: { get: async (k: string) => (k in store ? { [k]: store[k] } : {}), set: async (o: Record<string, unknown>) => void Object.assign(store, structuredClone(o)) }, managed: { get: async () => ({}) }, onChanged: { addListener: () => {}, removeListener: () => {} } } } }));
const { patchSettings, loadSettings, DEFAULT_SETTINGS } = await import('../src/lib/settings');
const { updateProtection, loadOwnProtection } = await import('../src/lib/protectionStore');
const { SenderTab } = await import('../src/ui/components/SenderTab');
const { hashPin } = await import('../src/lib/family');
const { analyzeRawEmail } = await import('../src/core/analyze');
const { fixture } = await import('./helpers');
(globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;

beforeEach(() => { for (const k of Object.keys(store)) delete store[k]; });

it('a panel with an old copy changes only what it means to change', async () => {
  await patchSettings({ familyMode: true, helperName: 'Sam', urlscanApiKey: ' key ' });
  await patchSettings({ theme: 'dark' });
  expect(await loadSettings()).toMatchObject({ familyMode: true, helperName: 'Sam', urlscanApiKey: 'key', theme: 'dark' });
});

it('two panels can both add to the protection list', async () => {
  await updateProtection((l) => ({ ...l, brands: [...l.brands, { name: 'My Bank', domains: ['mybank.com'] }] }));
  await updateProtection((l) => ({ ...l, brands: [...l.brands, { name: 'Other', domains: ['other.com'] }] }));
  expect((await loadOwnProtection()).brands.map((b) => b.name)).toEqual(['My Bank', 'Other']);
});

describe('remembering a sender', () => {
  const CLEAN = ['Authentication-Results: mx.google.com; dkim=pass header.d=example.com; spf=pass smtp.mailfrom=example.com; dmarc=pass header.from=example.com', 'From: Tom Hill <tom@example.com>', 'To: me@example.org', 'Subject: Hi', '', 'Lunch?'].join('\r\n');
  async function show(raw: string, settings = DEFAULT_SETTINGS) {
    const host = document.createElement('div');
    document.body.append(host);
    const report = await analyzeRawEmail(raw);
    await act(async () => createRoot(host).render(createElement(SenderTab, { report, settings, domainAge: undefined, onCheckAge: () => {} })));
    const click = (t: string) => act(async () => { [...host.querySelectorAll('button')].find((b) => b.textContent!.includes(t))!.click(); await new Promise((r) => setTimeout(r, 30)); });
    return { host, click };
  }
  it('is not offered on a scam', async () => {
    const { host } = await show(fixture('phishing-paypal.eml'));
    expect(host.textContent).toContain('You can’t trust or protect');
    expect(host.textContent).not.toContain('This is really');
  });
  it('shows the address first, and can be undone', async () => {
    const { host, click } = await show(CLEAN);
    await click('This is really');
    expect(host.textContent).toContain('tom@example.com');
    expect((await loadOwnProtection()).contacts).toEqual([]);
    await click('Yes, remember');
    expect((await loadOwnProtection()).contacts).toEqual([{ name: 'Tom Hill', addresses: ['tom@example.com'] }]);
    await click('Undo');
    expect((await loadOwnProtection()).contacts).toEqual([]);
  });
  it('needs the PIN when Settings are locked, and never adds a second address to a known name', async () => {
    const { host, click } = await show(CLEAN, { ...DEFAULT_SETTINGS, familyMode: true, familyPinSalt: 's', familyPinHash: await hashPin('1234', 's') });
    await click('This is really');
    await click('Yes, remember');
    // The PIN check is slow on purpose; act() must finish before the expectation, or a failed one drops the update.
    await vi.waitFor(async () => { await act(async () => {}); expect(host.textContent).toContain('PIN isn’t right'); }, 10_000);
    expect((await loadOwnProtection()).contacts).toEqual([]);
    await updateProtection((l) => ({ ...l, contacts: [{ name: 'Tom Hill', addresses: ['tom.hill@outlook.com'] }] }));
    const other = await show(CLEAN);
    await other.click('This is really');
    await other.click('Yes, remember');
    expect((await loadOwnProtection()).contacts[0]!.addresses).toEqual(['tom.hill@outlook.com']);
  }, 15_000);
});

it('scripts inside mail pages never load the API keys, old or new', async () => {
  Object.assign(store, { 'unmask:settings': { settingsVersion: 2, urlscanApiKey: 'OLDKEY' } });
  const before = await loadSettings({ withKeys: false });
  expect(before).toMatchObject({ canPreview: true, urlscanApiKey: '' });
  expect((await loadSettings()).urlscanApiKey).toBe('OLDKEY');
  await patchSettings({ vtApiKey: 'VT' });
  expect(JSON.stringify(store["unmask:settings"])).not.toMatch(/OLDKEY|"VT"/);
  expect(await loadSettings()).toMatchObject({ urlscanApiKey: 'OLDKEY', vtApiKey: 'VT', canPreview: true });
});
