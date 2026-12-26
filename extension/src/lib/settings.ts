import { browser } from 'wxt/browser';
import { loadPolicy, type DisableableService, type Lockable, type OrgPolicy } from './policy';

export interface Settings {
  /** Free key from virustotal.com → profile → API key. Stored only in this browser. */
  vtApiKey: string;
  /** Free key from urlscan.io → settings → API keys. */
  urlscanApiKey: string;
  /** A urlscan.io key is saved. All that the scripts inside mail pages need to know about it. */
  canPreview: boolean;
  /** Free key from hybrid-analysis.com → profile → API key (needs a vetted account). Only file hashes are sent. */
  hybridApiKey: string;
  /** Free Auth-Key from auth.abuse.ch, used for MalwareBazaar and URLhaus lookups. */
  abuseChKey: string;
  /** Base URL of the Unmask redirect-trace backend, e.g. https://unmask-trace.vercel.app */
  backendUrl: string;
  /** Look up how old the sender's domain is (sends only the domain name to rdap.org). */
  autoDomainAge: boolean;
  /** Warn on fake sign-in pages on any website (opt-in; needs access to all sites). */
  loginGuard: boolean;
  /** Panel colour theme; "system" follows the operating system. */
  theme: Theme;
  /** How "Trace redirects" works: inside Unmask, or through a self-hosted server. */
  traceMode: 'builtin' | 'server';
  /** Remember who emails you (on this device only) for "first contact" warnings. */
  senderHistory: boolean;
  /** Scam radar: download anonymous fingerprints of scams other users reported, and warn on a match. */
  scamRadar: boolean;
  /** Look up certificate history (crt.sh) and mail DNS records (dns.google) for the sender and link domains. */
  domainIntel: boolean;
  /** Look up who runs the sending server (reverse DNS, network) by sending its IP address to dns.google. */
  ipIntel: boolean;
  /** Red or amber banner above risky emails inside Gmail. */
  gmailBanner: boolean;
  /** Risk badge next to risky senders in the Gmail inbox list. */
  inboxBadges: boolean;
  /** "Wait, this goes to …" before risky links, and a warning when Reply goes elsewhere. */
  clickProtection: boolean;
  /** Plain words only: hides the technical tabs and details until asked for. */
  simpleMode: boolean;
  /** Larger text in the panel, for easier reading. */
  largeText: boolean;
  /** A "Peek" button on inbox rows to check an email without opening it. */
  peekButtons: boolean;
  /** Check new (unread) inbox emails automatically, before they are opened. */
  scanInbox: boolean;
  /** Let Chrome's built-in model (Gemini Nano) read the email on this computer. Off by default. */
  onDeviceAi: boolean;
  /** Family mode: no "Open anyway" on High risk emails, and an "Ask <helper>" button instead. */
  familyMode: boolean;
  /** The person to ask in family mode. */
  helperName: string;
  helperEmail: string;
  helperPhone: string;
  /** A slow (PBKDF2) fingerprint of the PIN; empty when Settings aren't locked. */
  familyPinHash: string;
  familyPinSalt: string;
  /** Fingerprint of the recovery code shown once when the PIN is set. */
  familyRecoveryHash: string;
  /** Settings layout version, for one-time upgrades of saved settings. */
  settingsVersion: number;
  /** What the organisation fixed by policy. Read fresh each time and never saved with the user's own settings. */
  org?: OrgPolicy;
}

/** Whether the organisation decided this setting, so it can't be changed here. */
export const isLocked = (s: Settings, key: Lockable) => s.org?.settings[key] !== undefined;
export const serviceOff = (s: Settings, service: DisableableService) => !!s.org?.disabledServices.includes(service);

export type Theme = 'system' | 'light' | 'dark';

/** Firefox asks users to agree before an add-on sends data taken from their email, even just a website's name. */
const FIREFOX = Boolean((import.meta.env as { FIREFOX?: boolean } | undefined)?.FIREFOX);

/** Turns the automatic lookups on or off. In Firefox, turning them on first shows Firefox's own question. */
export async function setLookups(patch: Partial<Pick<Settings, 'autoDomainAge' | 'domainIntel' | 'ipIntel'>>): Promise<Settings> {
  if (FIREFOX && Object.values(patch).some(Boolean)) {
    try {
      const ok = await browser.permissions.request({ data_collection: ['personalCommunications'] } as never);
      if (!ok) return loadSettings();
    } catch {
      // Firefox before 140 has no such question: the click on the switch is the answer.
    }
  }
  return patchSettings(patch);
}

export const DEFAULT_SETTINGS: Settings = {
  vtApiKey: '',
  urlscanApiKey: '',
  canPreview: false,
  hybridApiKey: '',
  abuseChKey: '',
  backendUrl: '',
  autoDomainAge: !FIREFOX,
  loginGuard: false,
  theme: 'system',
  traceMode: 'builtin',
  senderHistory: true,
  scamRadar: true,
  domainIntel: !FIREFOX,
  ipIntel: false,
  gmailBanner: true,
  inboxBadges: true,
  clickProtection: true,
  simpleMode: false,
  largeText: false,
  peekButtons: true,
  scanInbox: true,
  onDeviceAi: false,
  familyMode: false,
  helperName: '',
  helperEmail: '',
  helperPhone: '',
  familyPinHash: '',
  familyPinSalt: '',
  familyRecoveryHash: '',
  settingsVersion: 2,
};

/** Every protection inside Gmail, all on by default. */
export const PROTECTION_KEYS = ['gmailBanner', 'inboxBadges', 'clickProtection', 'peekButtons', 'scanInbox'] as const;

/**
 * Brings saved settings up to date. Version 2 turned every in-Gmail
 * protection on; settings saved before it may have them off.
 */
export function migrateSettings(stored: Partial<Settings> | undefined): { settings: Settings; changed: boolean } {
  const s = { ...DEFAULT_SETTINGS, ...(stored ?? {}) };
  if (!stored || (stored.settingsVersion ?? 1) >= 2) return { settings: s, changed: false };
  for (const k of PROTECTION_KEYS) s[k] = true;
  s.settingsVersion = 2;
  return { settings: s, changed: true };
}

const THEME_CACHE = 'unmask:theme';

/**
 * Applies the theme to <html>. Also mirrored in localStorage so the panel can
 * paint in the right theme before the async extension storage has loaded.
 */
export function applyTheme(theme: Theme): void {
  if (theme === 'system') document.documentElement.removeAttribute('data-theme');
  else document.documentElement.setAttribute('data-theme', theme);
  try {
    localStorage.setItem(THEME_CACHE, theme);
  } catch {
    // storage unavailable: the theme still applies for this session
  }
}

const TEXT_CACHE = 'unmask:text-size';

/** Larger text in the panel and Unmask's pages. Cached so the next page opens at the right size at once. */
export function applyTextSize(large: boolean): void {
  if (large) document.documentElement.setAttribute('data-text', 'large');
  else document.documentElement.removeAttribute('data-text');
  try {
    localStorage.setItem(TEXT_CACHE, large ? 'large' : 'normal');
  } catch {
    // storage unavailable
  }
}

export function applyCachedTheme(): void {
  try {
    if (localStorage.getItem(TEXT_CACHE) === 'large') document.documentElement.setAttribute('data-text', 'large');
    const t = localStorage.getItem(THEME_CACHE);
    if (t === 'light' || t === 'dark') document.documentElement.setAttribute('data-theme', t);
  } catch {
    // ignore
  }
}

export const SETTINGS_KEY = 'unmask:settings';
const KEY = SETTINGS_KEY;

/** API keys are kept apart, so the scripts running inside Gmail and Outlook never load them. */
export const KEYS_KEY = 'unmask:keys';
const SECRET = ['vtApiKey', 'urlscanApiKey', 'hybridApiKey', 'abuseChKey'] as const;
type Keys = Pick<Settings, (typeof SECRET)[number]>;

const keysOf = (s: Settings) => Object.fromEntries(SECRET.map((k) => [k, s[k]])) as Keys;
const NO_KEYS = keysOf(DEFAULT_SETTINGS);

async function loadOwnSettings(withKeys = true): Promise<Settings> {
  const stored = await browser.storage.local.get(KEY);
  const { settings, changed } = migrateSettings(stored[KEY] as Partial<Settings> | undefined);
  if (changed) await browser.storage.local.set({ [KEY]: settings });
  delete settings.org;
  if (!withKeys) return { ...settings, canPreview: settings.canPreview || settings.urlscanApiKey !== '', ...NO_KEYS };
  // Version 0.7 and earlier kept the keys with the other settings; the next save moves them.
  const keys = (await browser.storage.local.get(KEYS_KEY))[KEYS_KEY] as Partial<Keys> | undefined;
  return { ...settings, ...(keys ?? {}) };
}

/** The settings to act on: the user's own, with anything the organisation fixed on top. */
export async function loadSettings({ withKeys = true } = {}): Promise<Settings> {
  const [own, org] = await Promise.all([loadOwnSettings(withKeys), loadPolicy()]);
  return { ...own, ...org.settings, org };
}

export const SAVE_FAILED = 'unmask:save-failed';

/** Saves to this browser. A failure (usually a full disk) is announced, so no screen pretends it worked. */
export async function saveLocal(items: Record<string, unknown>): Promise<void> {
  try {
    await browser.storage.local.set(items);
  } catch (e) {
    globalThis.dispatchEvent?.(new CustomEvent(SAVE_FAILED));
    throw e;
  }
}

/** Runs one change at a time across every open panel and tab, so none overwrites another. */
export async function exclusive<T>(name: string, fn: () => Promise<T>): Promise<T> {
  const locks = globalThis.navigator?.locks;
  return locks ? ((await locks.request(name, fn)) as T) : fn();
}

const TRIMMED = ['vtApiKey', 'urlscanApiKey', 'hybridApiKey', 'abuseChKey', 'backendUrl'] as const;

/**
 * Saves only what changed, on top of what is stored now. A panel left open holds an old copy of the
 * settings; writing that back whole would undo choices made elsewhere. Returns the settings as saved.
 */
export async function patchSettings(patch: Partial<Settings>): Promise<Settings> {
  return exclusive(KEY, async () => {
    const org = await loadPolicy();
    const allowed = Object.fromEntries(Object.entries(patch).filter(([k]) => k !== 'org' && !(k in org.settings)));
    const next = { ...(await loadOwnSettings()), ...allowed };
    for (const k of TRIMMED) next[k] = next[k].trim();
    next.backendUrl = next.backendUrl.replace(/\/+$/, '');
    next.canPreview = next.urlscanApiKey !== '';
    await saveLocal({ [KEY]: { ...next, ...NO_KEYS }, [KEYS_KEY]: keysOf(next) });
    return { ...next, ...org.settings, org };
  });
}

/** Calls back with the settings whenever any page changes them. Returns a function that stops listening. */
export function onSettingsChanged(fn: (s: Settings) => void): () => void {
  const listener = (changes: Record<string, { newValue?: unknown }>, area: string) => {
    if ((area === 'local' && (changes[KEY] || changes[KEYS_KEY])) || area === 'managed') void loadSettings().then(fn);
  };
  browser.storage.onChanged.addListener(listener);
  return () => browser.storage.onChanged.removeListener(listener);
}
