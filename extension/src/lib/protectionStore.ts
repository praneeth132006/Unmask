import { browser } from 'wxt/browser';
import { exclusive, saveLocal } from './settings';
import { unwrapPolicy } from './policy';
import { EMPTY_PROTECTION, protectionProblems, sanitizeProtection, withManaged, type ProtectionList } from '../analyzers/protection';

export const PROTECTION_KEY = 'unmask:protection';
/** Policy key an IT admin sets for every browser in the organisation (see docs/TEAMS.md). */
export const MANAGED_KEY = 'protectionList';

/** The list this user built, kept only in this browser's extension storage. Edit this one. */
export async function loadOwnProtection(): Promise<ProtectionList> {
  try {
    const stored = await browser.storage.local.get(PROTECTION_KEY);
    return stored[PROTECTION_KEY] ? sanitizeProtection(stored[PROTECTION_KEY]) : EMPTY_PROTECTION;
  } catch {
    return EMPTY_PROTECTION;
  }
}

/**
 * The list the organisation pushes by policy (Google Admin, Group Policy, Intune).
 * Read-only for the user. Empty when the browser isn't managed or the browser has no managed storage.
 */
export async function loadManagedProtection(): Promise<ProtectionList> {
  return (await readManagedList()).list;
}

/** The pushed list, plus what in it couldn't be used, so an administrator finds a typing mistake. */
export async function readManagedList(): Promise<{ list: ProtectionList; problems: string[] }> {
  try {
    const raw = unwrapPolicy((await browser.storage.managed.get(MANAGED_KEY))[MANAGED_KEY]);
    return raw ? { list: sanitizeProtection(raw), problems: protectionProblems(raw) } : { list: EMPTY_PROTECTION, problems: [] };
  } catch {
    return { list: EMPTY_PROTECTION, problems: [] };
  }
}

/** Everything the checks should use: your own list plus your organisation's. */
export async function loadProtection(): Promise<ProtectionList> {
  const [own, managed] = await Promise.all([loadOwnProtection(), loadManagedProtection()]);
  return isEmptyProtection(managed) ? own : withManaged(own, managed);
}

export async function saveProtection(list: ProtectionList): Promise<ProtectionList> {
  const clean = sanitizeProtection(list);
  await saveLocal({ [PROTECTION_KEY]: clean });
  return clean;
}

/** Changes the stored list as it is now, not a copy an open panel loaded earlier. */
export async function updateProtection(change: (list: ProtectionList) => ProtectionList): Promise<ProtectionList> {
  return exclusive(PROTECTION_KEY, async () => saveProtection(change(await loadOwnProtection())));
}

export function onProtectionChanged(fn: () => void): () => void {
  const listener = (changes: Record<string, unknown>, area: string) => {
    if ((area === 'local' && PROTECTION_KEY in changes) || (area === 'managed' && MANAGED_KEY in changes)) fn();
  };
  browser.storage.onChanged.addListener(listener);
  return () => browser.storage.onChanged.removeListener(listener);
}

export function isEmptyProtection(l: ProtectionList): boolean {
  return !l.brands.length && !l.contacts.length && !l.trusted.length;
}
