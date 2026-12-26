/**
 * Scam radar: a shared early warning that never shares an email.
 *
 * When someone flags a scam, Unmask turns it into a handful of fingerprints:
 * one-way codes of the scam link's website, the sender's domain, the attached
 * files, and the shape of the subject and the layout. The email and its
 * recipient can't be worked out from them, but the website or sender domain
 * can: anyone may code a list of domains and compare. So the panel shows the
 * domains before sharing. Everyone's Unmask downloads the fingerprints a
 * maintainer approved, and warns when a new email matches one.
 */
import type { Finding, Report } from '../core/types';
import { BRANDS, brandOwningDomain, FREE_MAIL_DOMAINS } from './brands';
import { registrableDomain } from '../lib/domain';

/**
 * d: a website a link goes to; f: the sender's domain; a: an attached file;
 * s: the subject with names and numbers taken out; b: the email's layout.
 * The first three point at the scam itself; the last two only together.
 */
export type RadarType = 'd' | 'f' | 'a' | 's' | 'b';
const STRONG: ReadonlySet<RadarType> = new Set(['d', 'f', 'a']);

export interface RadarIndicator {
  type: RadarType;
  /** "<type>:<16 hex>", the only thing ever shared. */
  hash: string;
  /** What it was made from, kept on this device to explain a match. Never sent. */
  label: string;
}

export interface RadarEntry {
  h: string;
  /** Distinct people who reported it (Scam watch cases count as confirmed). */
  reports: number;
  firstSeen: string;
  source: 'scam-watch' | 'community';
  /** Brand the scam pretended to be, when the reporters' Unmask knew it. */
  brand?: string;
}

export interface RadarFeed {
  v: 1;
  updated: string;
  entries: RadarEntry[];
}

/** Fixed, public: it only stops the hashes being reused by other lists. It is not a secret and hides nothing. */
const PEPPER = 'unmask-radar-v1';
export const RADAR_HASH = /^[dfasb]:[0-9a-f]{16}$/;

export async function radarHash(type: RadarType, value: string): Promise<string> {
  const bytes = new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(`${PEPPER}|${type}|${value}`)));
  return `${type}:${[...bytes.slice(0, 8)].map((b) => b.toString(16).padStart(2, '0')).join('')}`;
}

/**
 * Services where every customer shares the domain. Their address alone says
 * nothing about one scam, so the full host name is used, and the biggest
 * shared services are left out entirely.
 */
const SHARED_HOSTING = /(^|\.)(firebaseapp\.com|web\.app|pages\.dev|workers\.dev|netlify\.app|vercel\.app|github\.io|glitch\.me|replit\.app|weebly\.com|wixsite\.com|000webhostapp\.com|ngrok-free\.app|trycloudflare\.com|blogspot\.com|herokuapp\.com|onrender\.com|square\.site|godaddysites\.com|webflow\.io|framer\.app|notion\.site|canva\.site|surge\.sh|azurewebsites\.net|amplifyapp\.com|appspot\.com|r2\.dev|ipfs\.io|dweb\.link|translate\.goog|lovable\.app|carrd\.co|b-cdn\.net)$/;
const NEVER = new Set([
  'google.com', 'gstatic.com', 'googleusercontent.com', 'googleapis.com', 'forms.gle', 'microsoft.com', 'office.com', 'live.com', 'sharepoint.com', 'windows.net',
  'dropbox.com', 'dropboxusercontent.com', 'typeform.com', 'jotform.com', 'w3.org', 'schema.org', 'youtube.com', 'facebook.com', 'instagram.com', 'linkedin.com',
  'twitter.com', 'x.com', 'whatsapp.com', 'apple.com', 'icloud.com', 'amazonaws.com', 'cloudfront.net', 'akamaihd.net', 'list-manage.com', 'sendgrid.net',
  'mailchimp.com', 'hubspotlinks.com', 'awstrack.me', 'bit.ly', 'tinyurl.com', 't.co', 'urldefense.com', 'safelinks.protection.outlook.com', 'outlook.com',
]);

/** The website a link really goes to, or null when it is too widely shared to mean anything. */
function linkTarget(host: string, domain: string): string | null {
  const h = host.toLowerCase().replace(/\.$/, '');
  if (SHARED_HOSTING.test(h)) return h;
  const d = domain.toLowerCase();
  if (!d || NEVER.has(d) || brandOwningDomain(d)) return null;
  return d;
}

/** "Your account 48213 is locked, Sam" → "your account 0 is locked, [name]" */
export function subjectShape(subject: string, names: string[]): string {
  let s = subject.toLowerCase().replace(/^\s*((re|fwd?|aw|wg|sv|tr)\s*:\s*)+/i, '');
  s = s.replace(/[\w.+-]+@[\w.-]+/g, '@').replace(/\d+/g, '0');
  for (const n of names) if (n.length >= 3) s = s.split(n).join('[name]');
  return s.replace(/[^\p{L}\p{N}@[\]\s]/gu, ' ').replace(/\s+/g, ' ').trim();
}

/** The sequence of HTML tags, without any text or attributes: what a phishing kit's template looks like. */
export function layoutShape(html: string | null): string | null {
  if (!html) return null;
  const tags = [...html.slice(0, 200_000).matchAll(/<([a-z][a-z0-9]*)\b/gi)].map((m) => m[1]!.toLowerCase());
  return tags.length >= 30 ? tags.slice(0, 400).join(',') : null;
}

/** One customer's page on a hosting service, or the service itself. */
export const isSharedHost = (host: string) => SHARED_HOSTING.test(host.toLowerCase());

/** Widely used services: a match on one of these would hit honest mail. */
export function isWidelyUsed(domain: string): boolean {
  return NEVER.has(domain) || FREE_MAIL_DOMAINS.has(domain) || !!brandOwningDomain(domain);
}

/** Every widely used website as a fingerprint, so an approval can refuse them without knowing what a code stands for. */
export async function widelyUsedHashes(): Promise<Set<string>> {
  const all = [...NEVER, ...FREE_MAIL_DOMAINS, ...BRANDS.flatMap((b) => b.domains)];
  return new Set((await Promise.all(all.flatMap((d) => [radarHash('d', d), radarHash('f', d)]))));
}

const doubtful = (l: Report['links'][number]) => l.flags.some((f) => f.severity === 'medium' || f.severity === 'high' || f.severity === 'critical');

/**
 * What may be shared about a scam. The innocent parties in it are left out: the person's own organisation, a company
 * whose address was only faked (DMARC didn't pass) or whose email was forwarded, and harmless links beside a flagged one.
 */
export async function radarShareable(report: Report): Promise<RadarIndicator[]> {
  const own = new Set(report.email.to.map((m) => registrableDomain(m.domain)).filter((d) => d && !FREE_MAIL_DOMAINS.has(d)));
  const flagged = report.links.some(doubtful);
  const links = report.links.filter((l) => !own.has(l.domain.toLowerCase()) && (!flagged || doubtful(l)));
  const from = report.email.from ? registrableDomain(report.email.from.domain) : '';
  const forwarded = /^\s*(?:fwd?|wg|tr|rv)\s*:/i.test(report.email.subject) || !!report.attachedEmails?.length;
  const senderProven = report.auth.dmarc === 'pass' && !own.has(from) && !forwarded;
  return (await radarIndicators({ ...report, links })).filter((i) => i.type !== 'f' || senderProven);
}

/** The fingerprints of an email, for comparing with the list on this device. */
export async function radarIndicators(report: Pick<Report, 'email' | 'links' | 'attachments'>): Promise<RadarIndicator[]> {
  const out = new Map<string, RadarIndicator>();
  const add = async (type: RadarType, value: string, label: string) => {
    const hash = await radarHash(type, value);
    if (!out.has(hash)) out.set(hash, { type, hash, label });
  };
  for (const l of report.links) {
    if (!l.host || (l.scheme && !/^https?$/i.test(l.scheme))) continue;
    const t = linkTarget(l.host, l.domain);
    if (t) await add('d', t, `the website ${t}`);
    if (out.size >= 8) break;
  }
  const from = report.email.from?.domain.toLowerCase() ?? '';
  const fromOrg = from ? registrableDomain(from) : '';
  if (fromOrg && !FREE_MAIL_DOMAINS.has(fromOrg) && !NEVER.has(fromOrg) && !brandOwningDomain(fromOrg)) await add('f', fromOrg, `the sender's domain ${fromOrg}`);
  for (const a of report.attachments.filter((x) => !x.inline && x.sha256).slice(0, 4)) await add('a', a.sha256.toLowerCase(), `the file ${a.filename}`);
  const names = report.email.to.flatMap((m) => [m.name, m.address.split('@')[0] ?? '']).flatMap((n) => n.toLowerCase().split(/[\s._-]+/)).filter(Boolean);
  const subject = subjectShape(report.email.subject, names);
  if (subject.length >= 12) await add('s', subject, 'the wording of the subject');
  const layout = layoutShape(report.email.html);
  if (layout) await add('b', layout, 'the layout of the email');
  return [...out.values()];
}

export interface RadarMatch {
  /** The strongest matching entries, one per indicator. */
  hits: { indicator: RadarIndicator; entry: RadarEntry }[];
  reports: number;
  confirmed: boolean;
}

/**
 * A match needs a website, sender domain or file that was reported, or the
 * subject and the layout together: either alone is shared by too many
 * harmless emails.
 */
export function matchRadar(indicators: RadarIndicator[], feed: RadarFeed | undefined): RadarMatch | null {
  if (!feed?.entries.length) return null;
  const byHash = new Map(feed.entries.map((e) => [e.h, e]));
  const hits = indicators.flatMap((i) => {
    const entry = byHash.get(i.hash);
    return entry ? [{ indicator: i, entry }] : [];
  });
  const strong = hits.filter((h) => STRONG.has(h.indicator.type));
  if (!strong.length && hits.length < 2) return null;
  const used = strong.length ? strong : hits;
  return { hits: used, reports: Math.max(...used.map((h) => h.entry.reports)), confirmed: used.some((h) => h.entry.source === 'scam-watch') };
}

function when(iso: string): string {
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? '' : d.toLocaleDateString('en-GB', { day: 'numeric', month: 'short', year: 'numeric' });
}

export function radarFindings(match: RadarMatch | null): Finding[] {
  if (!match) return [];
  const strong = match.confirmed || match.reports >= 3;
  const brand = match.hits.find((h) => h.entry.brand)?.entry.brand;
  const first = match.hits.map((h) => h.entry.firstSeen).sort()[0] ?? '';
  const parts = [...new Set(match.hits.map((h) => h.indicator.label))];
  const who = match.confirmed ? 'a scam already confirmed in Unmask’s Scam watch' : `a scam ${match.reports} Unmask users reported`;
  return [{
    id: 'scam-radar',
    category: 'content',
    severity: strong ? 'high' : 'medium',
    points: strong ? 30 : 18,
    title: match.confirmed ? 'Matches a confirmed scam campaign' : `${match.reports} Unmask users reported this scam`,
    detail: `It matches ${who}${brand ? ` pretending to be ${brand}` : ''}${first ? `, first seen ${when(first)}` : ''}: ${parts.join(', ')}. Only fingerprints were compared, on this device; no email was shared.`,
    plain: match.confirmed ? 'It is part of a scam campaign Unmask already knows about.' : 'Other Unmask users have already reported this same scam.',
    target: { kind: 'body' },
  }];
}

/** Keeps only well-formed entries, so a broken or tampered download can't do harm. */
export function sanitizeFeed(raw: unknown): RadarFeed | undefined {
  const f = raw as Partial<RadarFeed> | null;
  if (!f || f.v !== 1 || !Array.isArray(f.entries)) return undefined;
  const entries = f.entries
    .filter((e): e is RadarEntry => !!e && typeof e.h === 'string' && RADAR_HASH.test(e.h) && Number.isFinite(e.reports) && e.reports >= 1 && (e.source === 'scam-watch' || e.source === 'community'))
    .slice(0, 50_000)
    .map((e) => ({ h: e.h, reports: Math.min(Math.floor(e.reports), 9999), firstSeen: String(e.firstSeen ?? '').slice(0, 30), source: e.source, ...(typeof e.brand === 'string' && e.brand ? { brand: e.brand.slice(0, 60) } : {}) }));
  return { v: 1, updated: String(f.updated ?? '').slice(0, 30), entries };
}

/** Joins two feeds; when both list a fingerprint, the higher count wins. */
export function mergeFeeds(...feeds: (RadarFeed | undefined)[]): RadarFeed | undefined {
  const all = feeds.filter((f): f is RadarFeed => !!f);
  if (!all.length) return undefined;
  const map = new Map<string, RadarEntry>();
  for (const f of all) for (const e of f.entries) {
    const cur = map.get(e.h);
    if (!cur || e.source === 'scam-watch' || (cur.source !== 'scam-watch' && e.reports > cur.reports)) map.set(e.h, e);
  }
  return { v: 1, updated: all.map((f) => f.updated).sort().at(-1) ?? '', entries: [...map.values()] };
}
