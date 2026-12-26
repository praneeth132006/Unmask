/**
 * What an organisation sets for every browser it manages (Google Admin, Group Policy, Intune, a Mac profile,
 * Firefox's policies.json). Read-only here: the person at the computer can see it but not change it.
 */
import { browser } from 'wxt/browser';

/** On/off settings an administrator may fix. Keys, the helper and the PIN stay personal. */
export const LOCKABLE = ['gmailBanner', 'inboxBadges', 'clickProtection', 'peekButtons', 'scanInbox', 'loginGuard', 'senderHistory', 'scamRadar', 'autoDomainAge', 'domainIntel', 'ipIntel', 'simpleMode', 'largeText', 'onDeviceAi'] as const;
export type Lockable = (typeof LOCKABLE)[number];

export const SERVICES_TO_DISABLE = ['virustotal', 'urlscan', 'hybrid', 'abusech', 'phishtank', 'trace'] as const;
export type DisableableService = (typeof SERVICES_TO_DISABLE)[number];

export interface OrgPolicy {
  settings: Partial<Record<Lockable, boolean>>;
  /** Hides the buttons that send reports outside the organisation. */
  hidePublicReports: boolean;
  disabledServices: DisableableService[];
  /** Shown on warnings, e.g. "Forward it to security@acme.com". */
  helpText: string;
  helpUrl: string;
  /** What was wrong with the policy, in words an administrator can act on. */
  problems: string[];
}

export const NO_POLICY: OrgPolicy = { settings: {}, hidePublicReports: false, disabledServices: [], helpText: '', helpUrl: '', problems: [] };

/** Consoles differ: some wrap a policy as { "Value": … }, and the Windows registry stores it as JSON text. */
export function unwrapPolicy(v: unknown): unknown {
  for (let i = 0; i < 3; i++) {
    if (typeof v === 'string' && /^\s*[[{]/.test(v)) {
      try { v = JSON.parse(v); } catch { return v; }
    } else if (v && typeof v === 'object' && !Array.isArray(v) && Object.keys(v).length === 1 && 'Value' in v) v = (v as { Value: unknown }).Value;
    else break;
  }
  return v;
}

export function parsePolicy(raw: Record<string, unknown>): OrgPolicy {
  const problems: string[] = [];
  const settings: OrgPolicy['settings'] = {};
  const given = unwrapPolicy(raw.settings);
  if (given !== undefined && (typeof given !== 'object' || !given || Array.isArray(given))) problems.push('“settings” must be a list of names with true or false.');
  else for (const [k, v] of Object.entries((given ?? {}) as Record<string, unknown>)) {
    if (!(LOCKABLE as readonly string[]).includes(k)) problems.push(`“${k}” isn’t a setting that can be fixed.`);
    else if (typeof v !== 'boolean') problems.push(`“${k}” must be true or false.`);
    else settings[k as Lockable] = v;
  }
  const services = unwrapPolicy(raw.disabledServices);
  if (services !== undefined && !Array.isArray(services)) problems.push('“disabledServices” must be a list.');
  const asked = Array.isArray(services) ? services.map((x) => String(x).toLowerCase()) : [];
  for (const x of asked) if (!(SERVICES_TO_DISABLE as readonly string[]).includes(x)) problems.push(`“${x}” isn’t a service Unmask knows.`);
  const text = (v: unknown, max: number) => (typeof v === 'string' ? v.trim().slice(0, max) : '');
  const helpUrl = text(raw.helpUrl, 500);
  if (helpUrl && !/^(https:\/\/|mailto:)/i.test(helpUrl)) problems.push('“helpUrl” must start with https:// or mailto:.');
  return {
    settings, problems,
    hidePublicReports: raw.hidePublicReports === true,
    disabledServices: SERVICES_TO_DISABLE.filter((x) => asked.includes(x)),
    helpText: text(raw.helpText, 200),
    helpUrl: /^(https:\/\/|mailto:)/i.test(helpUrl) ? helpUrl : '',
  };
}

export async function loadPolicy(): Promise<OrgPolicy> {
  try {
    return parsePolicy((await browser.storage.managed.get(null)) as Record<string, unknown>);
  } catch {
    // Not managed, or a browser without managed storage (Safari).
    return NO_POLICY;
  }
}
