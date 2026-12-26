import { browser } from 'wxt/browser';

/** What Unmask learned or counted by itself. Your settings, keys and protection list are things you entered. */
const LEARNED = ['unmask:sender-history', 'unmask:verdicts', 'unmask:dismissed', 'unmask:stats', 'unmask:radar', 'unmask:lookups', 'unmask:family-log'];

/** Deletes what Unmask saved in this browser. With `everything`, also settings, keys and the protection list. */
export async function deleteSaved(everything: boolean): Promise<void> {
  if (everything) await browser.storage.local.clear();
  else await browser.storage.local.remove(LEARNED);
  await (browser.storage as { session?: { clear(): Promise<void> } }).session?.clear().catch(() => {});
  for (const k of Object.keys(localStorage)) if (k.startsWith('unmask')) localStorage.removeItem(k);
}
