/**
 * "This week, Unmask checked 42 emails and stopped 1 risky click." Counts
 * kept only in this browser, so people can see the protection working.
 * Nothing about the emails is stored: just numbers, and short fingerprints
 * of message ids so an email opened twice is counted once.
 */
export interface WeekStats {
  checked: number;
  warned: number;
  high: number;
  clicksStopped: number;
  repliesStopped: number;
  /** Brand names that risky emails pretended to be, with counts. Names of companies only. */
  brands?: Record<string, number>;
  /** Kinds of attack seen in risky emails (AttackKind), with counts. */
  kinds?: Record<string, number>;
  /** Clicks and replies stopped on emails that weren't High risk (those are counted in `high` already). */
  otherStopped?: number;
  /** The part of this week that fell in the next calendar year (weeks start on Monday). */
  nextYear?: WeekStats;
  /** Short hashes of the message keys counted this week. */
  seen: string[];
}

export interface PracticeStats {
  rounds: number;
  best: number;
  /** Rounds answered without a mistake. */
  perfect: number;
}

export interface Stats {
  weeks: Record<string, WeekStats>;
  practice?: PracticeStats;
}

export type StatEvent =
  | { type: 'checked'; key: string; verdict: 'clear' | 'suspicious' | 'high'; brand?: string; kind?: string }
  | { type: 'stopped'; what: 'link' | 'reply'; key?: string; high?: boolean }
  | { type: 'practice'; right: number; of: number };

export const EMPTY_STATS: Stats = { weeks: {} };
// Two years of weekly counts: enough for long streaks and a year-on-year view, still only numbers.
const KEEP_WEEKS = 104;
const MAX_SEEN = 2000;

/** Monday of the week, as YYYY-MM-DD in local time. */
export function weekOf(d: Date): string {
  const day = new Date(d.getFullYear(), d.getMonth(), d.getDate());
  day.setDate(day.getDate() - ((day.getDay() + 6) % 7));
  return `${day.getFullYear()}-${String(day.getMonth() + 1).padStart(2, '0')}-${String(day.getDate()).padStart(2, '0')}`;
}

/** A short, non-reversible tag for a message key (FNV-1a). */
function tag(key: string): string {
  let h = 0x811c9dc5;
  for (let i = 0; i < key.length; i++) h = Math.imul(h ^ key.charCodeAt(i), 0x01000193);
  return (h >>> 0).toString(36);
}

function bump(m: Record<string, number> | undefined, k: string): Record<string, number> {
  const next = { ...(m ?? {}) };
  if (!(k in next) && Object.keys(next).length >= 30) return next;
  next[k] = (next[k] ?? 0) + 1;
  return next;
}

const empty = (): WeekStats => ({ checked: 0, warned: 0, high: 0, clicksStopped: 0, repliesStopped: 0, seen: [] });

export function addEvent(stats: Stats, event: StatEvent, now = new Date()): Stats {
  if (event.type === 'practice') {
    const p = stats.practice ?? { rounds: 0, best: 0, perfect: 0 };
    const pct = event.of ? Math.round((event.right / event.of) * 100) : 0;
    return { ...stats, practice: { rounds: p.rounds + 1, best: Math.max(p.best, pct), perfect: p.perfect + (event.of > 0 && event.right === event.of ? 1 : 0) } };
  }
  const week = weekOf(now);
  const before = { ...empty(), ...(stats.weeks[week] ?? {}) };
  const cur = count(before, event);
  if (cur === before) return stats;
  // A week that spans New Year keeps the January days apart, so each year's recap gets its own days.
  if (Number(week.slice(0, 4)) !== now.getFullYear()) cur.nextYear = count({ ...empty(), ...(before.nextYear ?? {}) }, event);
  const weeks = { ...stats.weeks, [week]: cur };
  for (const old of Object.keys(weeks).sort().slice(0, -KEEP_WEEKS)) delete weeks[old];
  return { ...stats, weeks };
}

/** The counts with one event added, or the same object when the email or click was counted before. */
function count(before: WeekStats, event: Exclude<StatEvent, { type: 'practice' }>): WeekStats {
  const cur = { ...before, seen: [...before.seen] };
  if (event.type === 'checked') {
    const t = tag(event.key);
    if (cur.seen.includes(t)) return before;
    cur.seen.push(t);
    if (cur.seen.length > MAX_SEEN) cur.seen.shift();
    cur.checked++;
    if (event.verdict !== 'clear') cur.warned++;
    if (event.verdict === 'high') cur.high++;
    if (event.verdict !== 'clear') {
      if (event.brand) cur.brands = bump(cur.brands, event.brand.slice(0, 40));
      if (event.kind) cur.kinds = bump(cur.kinds, event.kind.slice(0, 40));
    }
  } else {
    // Clicking the same link three times is one stopped click.
    if (event.key) {
      const t = `${event.what}:${tag(event.key)}`;
      if (cur.seen.includes(t)) return before;
      cur.seen.push(t);
      if (cur.seen.length > MAX_SEEN) cur.seen.shift();
    }
    if (event.what === 'link') cur.clicksStopped++;
    else cur.repliesStopped++;
    if (!event.high) cur.otherStopped = (cur.otherStopped ?? 0) + 1;
  }
  return cur;
}

export function thisAndLastWeek(stats: Stats, now = new Date()): { thisWeek: WeekStats; lastWeek: WeekStats | null } {
  const last = new Date(now);
  last.setDate(last.getDate() - 7);
  return { thisWeek: stats.weeks[weekOf(now)] ?? empty(), lastWeek: stats.weeks[weekOf(last)] ?? null };
}

export function weekSentence(w: WeekStats): string {
  const parts = [`checked ${w.checked} email${w.checked === 1 ? '' : 's'}`];
  if (w.warned) parts.push(`warned you about ${w.warned}${w.high ? ` (${w.high} high risk)` : ''}`);
  const stopped = w.clicksStopped + w.repliesStopped;
  if (stopped) parts.push(`stopped ${w.clicksStopped ? `${w.clicksStopped} risky click${w.clicksStopped === 1 ? '' : 's'}` : ''}${w.clicksStopped && w.repliesStopped ? ' and ' : ''}${w.repliesStopped ? `${w.repliesStopped} ${w.repliesStopped === 1 ? 'reply' : 'replies'} to an impostor` : ''}`);
  return parts.length === 1 ? parts[0]! : `${parts.slice(0, -1).join(', ')} and ${parts[parts.length - 1]}`;
}

/**
 * Weeks in a row, up to this one, in which Unmask was protecting you. A week
 * with nothing checked yet doesn't break a streak that ran until last week.
 */
export function streakWeeks(stats: Stats, now = new Date()): number {
  let n = 0;
  const d = new Date(now);
  if (!(stats.weeks[weekOf(d)]?.checked)) d.setDate(d.getDate() - 7);
  while (stats.weeks[weekOf(d)]?.checked) {
    n++;
    d.setDate(d.getDate() - 7);
  }
  return n;
}

/** Scams caught across the weeks kept: High risk emails, plus clicks and replies stopped on other emails. */
export function scamsCaught(stats: Stats): number {
  return Object.values(stats.weeks).reduce((n, w) => n + (w.high || 0) + (w.otherStopped ?? 0), 0);
}

/** Badges earned, in the order they are shown. Only numbers from this device. */
export function badges(stats: Stats, now = new Date()): string[] {
  const out: string[] = [];
  const streak = streakWeeks(stats, now);
  if (streak >= 2) out.push(`${streak}-week streak`);
  const caught = scamsCaught(stats);
  if (caught >= 1) out.push(`${caught} scam${caught === 1 ? '' : 's'} caught`);
  if (stats.practice?.perfect) out.push('Perfect quiz');
  else if (stats.practice && stats.practice.best >= 70) out.push(`Quiz best ${stats.practice.best}%`);
  return out;
}

const num = (v: unknown) => (typeof v === 'number' && Number.isFinite(v) && v > 0 ? Math.floor(v) : 0);
const counts = (v: unknown) => (v && typeof v === 'object' ? Object.fromEntries(Object.entries(v).map(([k, n]) => [k, num(n)]).filter(([, n]) => n)) : undefined) as Record<string, number> | undefined;

function cleanWeek(v: unknown, nested = false): WeekStats | null {
  if (!v || typeof v !== 'object') return null;
  const w = v as Partial<WeekStats>;
  const next = nested ? null : cleanWeek(w.nextYear, true);
  return {
    checked: num(w.checked), warned: num(w.warned), high: num(w.high), clicksStopped: num(w.clicksStopped), repliesStopped: num(w.repliesStopped),
    ...(w.otherStopped ? { otherStopped: num(w.otherStopped) } : {}),
    ...(w.brands ? { brands: counts(w.brands) } : {}),
    ...(w.kinds ? { kinds: counts(w.kinds) } : {}),
    ...(next ? { nextYear: next } : {}),
    seen: Array.isArray(w.seen) ? w.seen.filter((x) => typeof x === 'string') : [],
  };
}

/** Whatever is in storage, made safe to use: damaged parts are dropped, the rest is kept. */
export function sanitizeStats(v: unknown): Stats {
  if (!v || typeof v !== 'object') return EMPTY_STATS;
  const { weeks, practice } = v as Partial<Stats>;
  const clean: Stats = { weeks: {} };
  if (weeks && typeof weeks === 'object') for (const [k, w] of Object.entries(weeks)) {
    const c = /^\d{4}-\d\d-\d\d$/.test(k) ? cleanWeek(w) : null;
    if (c) clean.weeks[k] = c;
  }
  if (practice && typeof practice === 'object') clean.practice = { rounds: num(practice.rounds), best: Math.min(100, num(practice.best)), perfect: num(practice.perfect) };
  return clean;
}
