/**
 * Builds the public Scam radar list (feeds/radar.json on the website) from
 * two sources:
 *  - Scam watch: cases the project has confirmed.
 *  - Community reports: GitHub issues made by the "Report on GitHub" button.
 *    A maintainer looks at each and approves it with scripts/radar-approve.mjs.
 *    Label an issue radar-reject to drop it from the waiting list.
 */
import { radarHash, RADAR_HASH, sanitizeFeed, type RadarEntry, type RadarFeed } from '../analyzers/radar';
import { caseTime } from './feed';

/** Community reports older than this drop off: scam sites are short-lived and domains get re-used. */
const MAX_AGE_DAYS = 180;

export interface RadarIssue {
  user: string;
  createdAt: string;
  title: string;
  body: string;
  labels: string[];
}

export interface RadarReportBody {
  h: string[];
  brand?: string;
}

/** The fingerprints in an issue, or null when it isn't a well-formed report. */
export function parseRadarIssue(body: string): RadarReportBody | null {
  const m = body.match(/```radar\s*\n([\s\S]{1,4000}?)\n```/);
  if (!m) return null;
  try {
    const j = JSON.parse(m[1]!) as { v?: unknown; h?: unknown; brand?: unknown };
    if (j.v !== 1 || !Array.isArray(j.h)) return null;
    const h = [...new Set(j.h.filter((x): x is string => typeof x === 'string' && RADAR_HASH.test(x)))].slice(0, 16);
    if (!h.length) return null;
    const brand = typeof j.brand === 'string' ? j.brand.replace(/[^\p{L}\p{N} .&'-]/gu, '').trim().slice(0, 40) : '';
    return { h, ...(brand ? { brand } : {}) };
  } catch {
    return null;
  }
}

export interface ScamCase {
  date: string;
  brand: string;
  indicators: string[];
}

export interface RadarCandidate extends RadarEntry { issues: number[] }

/** Reported fingerprints, for a maintainer to look at. Being on this list publishes nothing. */
export function tallyReports(issues: (RadarIssue & { number?: number })[], now = new Date()): RadarCandidate[] {
  const cutoff = now.getTime() - MAX_AGE_DAYS * 86_400_000;
  const seen = new Map<string, { users: Set<string>; first: string; brands: Map<string, number>; issues: number[] }>();
  for (const issue of issues) {
    if (!issue.title.startsWith('[radar]') || issue.labels.includes('radar-reject')) continue;
    if (Date.parse(issue.createdAt) < cutoff) continue;
    const report = parseRadarIssue(issue.body);
    if (!report) continue;
    for (const h of report.h) {
      const s = seen.get(h) ?? { users: new Set<string>(), first: issue.createdAt, brands: new Map<string, number>(), issues: [] as number[] };
      s.users.add(issue.user.toLowerCase());
      if (issue.createdAt < s.first) s.first = issue.createdAt;
      if (report.brand) s.brands.set(report.brand, (s.brands.get(report.brand) ?? 0) + 1);
      if (issue.number !== undefined) s.issues.push(issue.number);
      seen.set(h, s);
    }
  }
  return [...seen].map(([h, s]) => {
    const brand = [...s.brands].sort((a, b) => b[1] - a[1])[0]?.[0];
    return { h, reports: s.users.size, firstSeen: s.first, source: 'community' as const, ...(brand ? { brand } : {}), issues: s.issues };
  });
}

/**
 * The published list: Scam watch cases, plus the fingerprints a maintainer approved into site/radar-approved.json.
 * Reports alone never publish anything. Accounts are free, so a count of reporters proves nothing, and an issue can be
 * edited after it was read; the approved file holds the exact codes that were looked at.
 */
export async function buildRadarFeed(cases: ScamCase[], approved: unknown, now = new Date()): Promise<RadarFeed> {
  const entries = new Map<string, RadarEntry>();
  for (const c of cases) {
    const firstSeen = caseTime(c.date);
    for (const raw of c.indicators) {
      const domain = raw.toLowerCase().replace(/\[\.\]/g, '.').trim();
      if (!domain) continue;
      // A case's domain can be where the links go or where the email came from.
      for (const type of ['d', 'f'] as const) {
        const h = await radarHash(type, domain);
        entries.set(h, { h, reports: 1, firstSeen, source: 'scam-watch', ...(c.brand ? { brand: c.brand } : {}) });
      }
    }
  }
  const cutoff = now.getTime() - MAX_AGE_DAYS * 86_400_000;
  const ok = sanitizeFeed({ v: 1, updated: '', entries: Array.isArray(approved) ? approved.map((e) => ({ ...(e as object), source: 'community' })) : [] })?.entries ?? [];
  for (const e of ok) if (!entries.has(e.h) && Date.parse(e.firstSeen) >= cutoff) entries.set(e.h, e);
  return { v: 1, updated: now.toISOString(), entries: [...entries.values()].sort((a, b) => a.h.localeCompare(b.h)) };
}
