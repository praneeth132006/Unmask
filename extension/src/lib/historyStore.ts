import { browser } from 'wxt/browser';
import type { Report } from '../core/types';
import { acceptPayees, EMPTY_HISTORY, recordSender, sanitizeHistory, type SenderHistory } from '../analyzers/history';
import { exclusive } from './settings';
import { isPrivateWindow } from './privateWindow';
import { senderTraits } from '../analyzers/fingerprint';

const KEY = 'unmask:sender-history';

/** The sender history, kept only in this browser's extension storage. */
export async function loadHistory(): Promise<SenderHistory> {
  try {
    const stored = await browser.storage.local.get(KEY);
    return sanitizeHistory(stored[KEY]);
  } catch {
    return EMPTY_HISTORY;
  }
}

/**
 * Learns the sender of an analyzed email. High-risk emails are never learned,
 * so a phisher can't make themselves "known" by sending twice. A bank account is learned only from an email without warnings.
 */
export async function rememberSender(report: Report): Promise<void> {
  if (report.verdict === 'high' || !report.email.from || isPrivateWindow()) return;
  await exclusive(KEY, async () => {
    const history = await loadHistory();
    const next = recordSender(history, report.email, Date.now(), senderTraits(report.email, report.auth, report.forensics?.hops ?? [], report.links), report.verdict === 'clear' ? report.payees : []);
    if (next !== history) await browser.storage.local.set({ [KEY]: next });
  });
}

/** Remembers a changed bank account the reader has confirmed with the sender. */
export async function confirmPayees(report: Report): Promise<void> {
  const from = report.email.from;
  if (!from || !report.payees?.length) return;
  await exclusive(KEY, async () => {
    await browser.storage.local.set({ [KEY]: acceptPayees(await loadHistory(), from.address, report.payees!) });
  });
}

export async function clearHistory(): Promise<void> {
  await browser.storage.local.remove(KEY);
}

export function historySize(h: SenderHistory): number {
  return Object.keys(h.senders).length;
}
