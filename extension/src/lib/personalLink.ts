/**
 * Links in emails often carry a code made for one person. Visiting such a link, even from a scanner, tells the
 * sender that this person's email was read. These helpers spot the code and take it out.
 */
const ADDRESS = /[\w.+-]+(?:@|%40)[\w-]+(?:\.[\w-]+)+/i;

function decoded(s: string): string {
  try { s = decodeURIComponent(s); } catch { /* keep as written */ }
  if (/^[\w+/-]{12,}={0,2}$/.test(s)) {
    try { return `${s} ${atob(s.replace(/-/g, '+').replace(/_/g, '/').replace(/=+$/, ''))}`; } catch { /* not base64 */ }
  }
  return s;
}

/** Long and unlike a word: "a8f3c09b1d77e2c4", a UUID, "Zk9xQ2JtLWp3aA". Not "summer-sale-2026-offers". */
function isCode(s: string): boolean {
  const t = decoded(s).split(' ')[0]!;
  if (/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-/i.test(t) || /(?:^|[^a-z0-9])[0-9a-f]{16,}(?:$|[^a-z0-9])/i.test(t)) return true;
  return t.split(/[-_.,~|:]/).some((w) => w.length >= 14 && /\d/.test(w) && /[a-z]/i.test(w)) || (/^[\w-]{20,}={0,2}$/.test(t) && /\d/.test(t) && /[a-z]/.test(t) && /[A-Z]/.test(t));
}

const parts = (u: URL) => ({ path: u.pathname.split('/').filter(Boolean), query: [...u.searchParams.values()], hash: u.hash.replace(/^#/, '') });

/** What in a link points at one person: their address, or a code that may stand for them. */
export function personalPart(url: string): 'address' | 'code' | null {
  let u: URL;
  try { u = new URL(url); } catch { return null; }
  const { path, query, hash } = parts(u);
  const all = [...path, ...query, ...hash.split(/[&=]/)].filter(Boolean);
  if (all.some((s) => ADDRESS.test(decoded(s)))) return 'address';
  return all.some(isCode) ? 'code' : null;
}

/** The link without its query, fragment and personal path parts. It may lead somewhere else than the full one. */
export function withoutPersonalPart(url: string): string {
  const u = new URL(url);
  const path = parts(u).path.filter((s) => !ADDRESS.test(decoded(s)) && !isCode(s));
  return `${u.origin}/${path.join('/')}`;
}
