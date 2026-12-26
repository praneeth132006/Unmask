import { browser } from 'wxt/browser';
import { mergeFeeds, sanitizeFeed, type RadarFeed } from '../analyzers/radar';
import { loadSettings } from './settings';

/**
 * Scam radar on this device. The list of reported fingerprints is
 * downloaded from the Unmask website (a plain file, the same for everyone)
 * and kept here. Downloading it sends nothing about your email.
 */
export const RADAR_FEED_URL = 'https://praneeth132006.github.io/Unmask/feeds/radar.json';
export const RADAR_KEY = 'unmask:radar';
const MAX_AGE = 6 * 60 * 60 * 1000;
/** After a failed download, wait before trying again. */
const RETRY = 30 * 60 * 1000;

interface Cached {
  feed?: RadarFeed;
  fetched: number;
  tried: number;
}

async function readCache(): Promise<Cached> {
  try {
    const c = (await browser.storage.local.get(RADAR_KEY))[RADAR_KEY] as Partial<Cached> | undefined;
    const time = (v: unknown) => (typeof v === 'number' && v <= Date.now() ? v : 0);
    const ok = Array.isArray(c?.feed?.entries);
    // A damaged list counts as never downloaded, so a fresh one replaces it.
    return { ...(ok ? { feed: c!.feed } : {}), fetched: ok ? time(c!.fetched) : 0, tried: time(c?.tried) };
  } catch {
    return { fetched: 0, tried: 0 };
  }
}

/** Downloads the list now. Runs in the background worker or an extension page. */
export async function refreshRadar(fetcher: typeof fetch = fetch, now = Date.now()): Promise<RadarFeed | undefined> {
  const cache = await readCache();
  try {
    const res = await fetcher(RADAR_FEED_URL, { cache: 'no-cache', credentials: 'omit' });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const feed = mergeFeeds(sanitizeFeed(await res.json()));
    await browser.storage.local.set({ [RADAR_KEY]: { feed, fetched: now, tried: now } satisfies Cached });
    return feed;
  } catch {
    await browser.storage.local.set({ [RADAR_KEY]: { ...cache, tried: now } satisfies Cached }).catch(() => {});
    return cache.feed;
  }
}

/** True when the saved list is old enough to download again. */
export function radarStale(c: Pick<Cached, 'fetched' | 'tried'>, now = Date.now()): boolean {
  return now - c.fetched > MAX_AGE && now - c.tried > RETRY;
}

/**
 * The fingerprints to check emails against, or undefined when Scam radar is
 * off. Never waits for the network: a stale list is used while the
 * background worker fetches a fresh one.
 */
export async function loadRadar(): Promise<RadarFeed | undefined> {
  const settings = await loadSettings().catch(() => null);
  if (!settings?.scamRadar) return undefined;
  const cache = await readCache();
  if (radarStale(cache)) void browser.runtime.sendMessage({ type: 'unmask:radar-refresh' }).catch(() => {});
  return cache.feed;
}

export async function radarStatus(): Promise<{ entries: number; fetched: number }> {
  const c = await readCache();
  return { entries: c.feed?.entries.length ?? 0, fetched: c.fetched };
}
