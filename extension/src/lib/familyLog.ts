import { browser } from 'wxt/browser';
import { exclusive } from './settings';
import type { Report } from '../core/types';

/** For the helper: which scams reached this mailbox and what was stopped. Kept in this browser, never sent. */
export const FAMILY_LOG_KEY = 'unmask:family-log';
const MAX = 50;

export interface FamilyEvent { at: number; what: 'opened' | 'link' | 'reply'; from: string }

export const FAMILY_EVENT_TEXT: Record<FamilyEvent['what'], string> = {
  opened: 'Opened a High risk email',
  link: 'Stopped before opening a risky link',
  reply: 'Stopped before answering a risky email',
};

export async function loadFamilyLog(): Promise<FamilyEvent[]> {
  const v = (await browser.storage.local.get(FAMILY_LOG_KEY).catch(() => ({}) as Record<string, unknown>))[FAMILY_LOG_KEY];
  return Array.isArray(v) ? (v as FamilyEvent[]) : [];
}

export async function logFamilyEvent(what: FamilyEvent['what'], report: Report, at = Date.now()): Promise<void> {
  const from = report.email.from?.address ?? 'unknown sender';
  await exclusive(FAMILY_LOG_KEY, async () => {
    const log = await loadFamilyLog();
    if (log.some((e) => e.what === what && e.from === from && at - e.at < 3_600_000)) return;
    await browser.storage.local.set({ [FAMILY_LOG_KEY]: [{ at, what, from }, ...log].slice(0, MAX) });
  }).catch(() => {});
}
