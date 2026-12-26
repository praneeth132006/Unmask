import { browser } from 'wxt/browser';
import { exclusive } from './settings';

/** Answers from public registries, kept so that opening the same sender's mail again asks nobody. */
export const LOOKUP_KEY = 'unmask:lookups';
const DAY = 86_400_000;
const MAX = 400;

type Saved = Record<string, { at: number; until: number; value: unknown }>;

const read = async (): Promise<Saved> => ((await browser.storage.local.get(LOOKUP_KEY).catch(() => ({}) as Record<string, unknown>))[LOOKUP_KEY] as Saved | undefined) ?? {};

/** `days` may look at the answer: a brand-new website's record changes sooner. */
export async function cachedLookup<T>(kind: string, name: string, ask: () => Promise<T>, days: (v: T) => number = () => 30, now = Date.now()): Promise<T> {
  const id = `${kind}|${name}`;
  const hit = (await read())[id];
  if (hit && hit.until > now) return hit.value as T;
  const value = await ask();
  await exclusive(LOOKUP_KEY, async () => {
    const all = { ...(await read()), [id]: { at: now, until: now + days(value) * DAY, value } };
    const keep = Object.entries(all).filter(([, v]) => v.until > now).sort((a, b) => b[1].at - a[1].at).slice(0, MAX);
    await browser.storage.local.set({ [LOOKUP_KEY]: Object.fromEntries(keep) });
  }).catch(() => {});
  return value;
}
