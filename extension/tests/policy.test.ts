/** What an administrator pushes must win, survive every console's format, and explain its own mistakes. */
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

const local: Record<string, unknown> = {};
let managed: Record<string, unknown> = {};
vi.mock('wxt/browser', () => ({ browser: { storage: {
  local: { get: async (k: string) => (k in local ? { [k]: local[k] } : {}), set: async (o: Record<string, unknown>) => void Object.assign(local, structuredClone(o)) },
  managed: { get: async (k: string | null) => (k === null ? managed : k in managed ? { [k]: managed[k] } : {}) },
  onChanged: { addListener: () => {}, removeListener: () => {} },
} } }));
const { loadSettings, patchSettings, isLocked, serviceOff, SETTINGS_KEY } = await import('../src/lib/settings');
const { loadProtection, readManagedList, saveProtection } = await import('../src/lib/protectionStore');
const { parsePolicy, LOCKABLE, SERVICES_TO_DISABLE } = await import('../src/lib/policy');
const { ADMIN_FORMATS, adminFile, CHROME_ID, FIREFOX_ID } = await import('../src/lib/adminFormats');
const { readSetupFile, setupFile } = await import('../src/lib/setupFile');
type Format = keyof typeof ADMIN_FORMATS;

beforeEach(() => { for (const k of Object.keys(local)) delete local[k]; managed = {}; });

it('fixes a setting without overwriting what the person chose', async () => {
  await patchSettings({ gmailBanner: false, theme: 'dark' });
  managed = { settings: { gmailBanner: true, scamRadar: false }, disabledServices: ['VirusTotal'] };
  const s = await patchSettings({ gmailBanner: false, scamRadar: true, largeText: true });
  expect(s).toMatchObject({ gmailBanner: true, scamRadar: false, largeText: true, theme: 'dark' });
  expect(isLocked(s, 'gmailBanner')).toBe(true);
  expect(isLocked(s, 'largeText')).toBe(false);
  expect(serviceOff(s, 'virustotal')).toBe(true);
  expect(local[SETTINGS_KEY]).not.toHaveProperty('org');
  managed = {};
  expect(await loadSettings()).toMatchObject({ gmailBanner: false, scamRadar: true });
});

it('an employee’s own entry cannot switch off the company’s', async () => {
  managed = { protectionList: { label: 'Acme IT', contacts: [{ name: 'Priya Menon', addresses: ['priya@acme.com'] }], brands: [{ name: 'Acme Payroll', domains: ['acmepay.com'] }] } };
  await saveProtection({ version: 1, contacts: [{ name: 'priya  menon', addresses: ['priya.menon@gmail.com'] }, { name: 'My Mum', addresses: ['mum@home.org'] }], brands: [{ name: 'ACME payroll', domains: ['acme-pay.top'] }], trusted: [] });
  const l = await loadProtection();
  expect(l.contacts).toEqual([{ name: 'Priya Menon', addresses: ['priya@acme.com'] }, { name: 'My Mum', addresses: ['mum@home.org'] }]);
  expect(l.brands).toEqual([{ name: 'Acme Payroll', domains: ['acmepay.com'] }]);
});

it('a long personal list cannot push the company’s entries out', async () => {
  await saveProtection({ version: 1, brands: [], trusted: [], contacts: Array.from({ length: 200 }, (_, i) => ({ name: `Person ${i}`, addresses: [`p${i}@x.org`] })) });
  managed = { protectionList: { contacts: [{ name: 'The Boss', addresses: ['boss@acme.com'] }] } };
  expect((await loadProtection()).contacts[0]!.name).toBe('The Boss');
});

it('says what is wrong instead of ignoring it', async () => {
  managed = { protectionList: { brands: [{ name: 'Bad Vendor', domains: 'bad.com' }, { name: 'Good', domains: ['good.com'] }], trusted: ['nonsense'] } };
  const { list, problems } = await readManagedList();
  expect(list.brands).toHaveLength(1);
  expect(problems.join(' ')).toMatch(/Bad Vendor was skipped.*nonsense/);
  managed = { protectionList: '{"brands": [' };
  expect((await readManagedList()).problems).toHaveLength(1);
  const p = parsePolicy({ settings: { gmailBaner: true, inboxBadges: 'yes' }, disabledServices: ['foo'], helpUrl: 'javascript:alert(1)' });
  expect(p.problems).toHaveLength(4);
  expect(p.helpUrl).toBe('');
});

it('the schema browsers check policies against lists the same names', () => {
  const schema = JSON.parse(readFileSync(join(__dirname, '../public/managed_schema.json'), 'utf8'));
  expect(Object.keys(schema.properties.settings.properties)).toEqual([...LOCKABLE]);
  for (const s of SERVICES_TO_DISABLE) expect(schema.properties.disabledServices.description).toContain(s);
});

const EXAMPLE = {
  protectionList: { label: 'Acme IT', brands: [{ name: 'Acme Payroll', domains: ['acmepayroll.com'] }], contacts: [{ name: 'Zoë “Z” O\'Neil & Co', addresses: ['zoe@acme.com'] }], trusted: ['acme.com'] },
  settings: { gmailBanner: true, clickProtection: true },
  hidePublicReports: true,
  helpText: 'Forward it to security@acme.com, then delete it.',
  helpUrl: 'mailto:security@acme.com',
  skipWelcome: true,
};
const UUIDS = ['5B0E2C0A-6B0F-4B0B-9E0C-1D6F0A3C7A11', '9C1D4E7F-2A3B-4C5D-8E6F-7A8B9C0D1E22', 'E3F4A5B6-C7D8-49E0-A1B2-C3D4E5F60733'];

/** Reads each file back the way its console would hand it to the browser. */
const readBack: Record<Format, (text: string) => Record<string, unknown>> = {
  google: (t) => JSON.parse(t),
  firefox: (t) => JSON.parse(t).policies['3rdparty'].Extensions[FIREFOX_ID],
  reg: (t) => {
    expect(t).toContain(`Edge\\3rdparty\\extensions\\${CHROME_ID}\\policy]`);
    const out: Record<string, unknown> = {};
    for (const m of t.split('\r\n').slice(3, 9).join('\n').matchAll(/^"(\w+)"=(?:dword:(\d+)|"(.*)")$/gm)) out[m[1]!] = m[2] ? Number(m[2]) === 1 : m[3]!.replace(/\\(["\\])/g, '$1');
    return out;
  },
  intune: (t) => {
    const out: Record<string, unknown> = {};
    for (const m of t.matchAll(/-Name '(\w+)' -PropertyType (?:DWord -Value (\d)|String -Value '((?:[^']|'')*)')/g)) out[m[1]!] = m[2] ? m[2] === '1' : m[3]!.replace(/''/g, "'");
    return out;
  },
  mac: (t) => {
    const value = (el: Element): unknown => {
      if (el.localName === 'dict') return dict(el);
      if (el.localName === 'array') return [...el.children].map(value);
      return el.localName === 'true' ? true : el.localName === 'false' ? false : el.textContent;
    };
    const dict = (el: Element) => Object.fromEntries([...el.children].flatMap((c, i, all) => (c.localName === 'key' ? [[c.textContent!, value(all[i + 1]!)]] : [])));
    const doc = new DOMParser().parseFromString(t.replace(/<!DOCTYPE[^>]*>/, ''), 'text/xml');
    return (dict(doc.documentElement.firstElementChild!) as { PayloadContent: Record<string, unknown>[] }).PayloadContent[0]!;
  },
};

it.each(Object.keys(ADMIN_FORMATS) as Format[])('%s: the ready-made file in docs/templates carries the whole policy', async (format) => {
  let n = 0;
  const text = adminFile(format, EXAMPLE, () => UUIDS[n++]!);
  const dir = join(__dirname, '../../docs/templates'), path = join(dir, ADMIN_FORMATS[format].file);
  if (process.env.UPDATE_TEMPLATES || !existsSync(path)) { mkdirSync(dir, { recursive: true }); writeFileSync(path, text); }
  expect(readFileSync(path, 'utf8')).toBe(text);
  managed = readBack[format](text);
  if (format === 'google') managed = Object.fromEntries(Object.entries(managed).map(([k, v]) => [k, (v as { Value: unknown }).Value]));
  const { list, problems } = await readManagedList();
  expect(problems).toEqual([]);
  expect(list).toMatchObject(EXAMPLE.protectionList);
  expect((await loadSettings()).org).toMatchObject({ settings: EXAMPLE.settings, hidePublicReports: true, helpText: EXAMPLE.helpText, helpUrl: EXAMPLE.helpUrl, problems: [] });
});

it('a family set-up file carries the helper, never the PIN or keys, and is ignored without a real helper', async () => {
  const s = await patchSettings({ familyMode: true, helperName: 'Sam', helperEmail: 'sam@example.org', vtApiKey: 'SECRET', familyPinHash: 'HASH' });
  const file = setupFile({ version: 1, brands: [], contacts: [], trusted: ['acme.com'] }, s);
  expect(file).not.toMatch(/SECRET|HASH/);
  expect(readSetupFile(file)).toMatchObject({ list: { trusted: ['acme.com'] }, setup: { familyMode: true, helperEmail: 'sam@example.org' } });
  expect(readSetupFile('{"setup":{"familyMode":true,"helperEmail":"nope"}}').setup).toBeNull();
});
