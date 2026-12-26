/**
 * Pure helpers for Unmask's built-in redirect tracer (background worker).
 * The parsing mirrors backend/src/trace.ts so both tracers agree.
 */

/** Opening tags named `name`, each cut at its '>' and at most 2 KB: linear time, no ReDoS. */
export function tagsNamed(html: string, name: string, max = 200): string[] {
  const lower = html.toLowerCase();
  const needle = `<${name}`;
  const out: string[] = [];
  for (let i = lower.indexOf(needle); i >= 0 && out.length < max; i = lower.indexOf(needle, i + needle.length)) {
    const end = lower.indexOf('>', i);
    out.push(html.slice(i, Math.min(end < 0 ? html.length : end + 1, i + 2048)));
  }
  return out;
}

function decodeEntities(s: string): string {
  // &amp; last, so "&amp;#47;" stays the literal text "&#47;" instead of becoming "/".
  return s.replace(/&#x2F;/gi, '/').replace(/&#47;/g, '/').replace(/&amp;/g, '&');
}

/** A <meta refresh> or simple `location = "…"` redirect in a page, without running it. */
export function findClientRedirect(html: string): { target: string; via: 'meta-refresh' | 'javascript' } | null {
  for (const tag of tagsNamed(html, 'meta')) {
    if (!/http-equiv\s*=\s*["']?refresh/i.test(tag)) continue;
    const url = tag.match(/content\s*=\s*["']?\s*\d*\s*[;,]?\s*url\s*=\s*['"]?([^"'>\s]{1,2048})/i)?.[1];
    if (url) return { target: decodeEntities(url), via: 'meta-refresh' };
  }
  const lower = html.toLowerCase();
  let seen = 0;
  for (let i = lower.indexOf('location'); i >= 0 && seen < 200; i = lower.indexOf('location', i + 8), seen++) {
    const window = html.slice(i, i + 2100);
    const m =
      window.match(/^location(?:\.href)?\s*=\s*["'`]([^"'`]{1,2048})["'`]/i) ??
      window.match(/^location\.(?:replace|assign)\(\s*["'`]([^"'`]{1,2048})["'`]\s*\)/i);
    const target = m?.[1];
    // A path alone counts only on a tiny page, which exists just to send you on; bigger pages use it in menus.
    if (target && (/^(https?:)?\/\//i.test(target) || (html.length < 4096 && /^(\.{0,2}\/|\?|[\w-]+(\/|\.(php|html?|aspx?|jsp)\b))/i.test(target)))) return { target: decodeEntities(target), via: 'javascript' };
  }
  return null;
}

function ipv4ToInt(ip: string): number | null {
  const parts = ip.split('.');
  if (parts.length !== 4) return null;
  let n = 0;
  for (const p of parts) {
    if (!/^\d{1,3}$/.test(p) || Number(p) > 255) return null;
    n = n * 256 + Number(p);
  }
  return n;
}

const PRIVATE_V4: [string, number][] = [
  ['0.0.0.0', 8], ['10.0.0.0', 8], ['100.64.0.0', 10], ['127.0.0.0', 8], ['169.254.0.0', 16], ['172.16.0.0', 12],
  ['192.0.0.0', 24], ['192.168.0.0', 16], ['198.18.0.0', 15], ['224.0.0.0', 4], ['240.0.0.0', 4],
];

const isPrivateV4 = (v4: number) =>
  PRIVATE_V4.some(([net, bits]) => {
    const mask = (0xffffffff << (32 - bits)) >>> 0;
    return ((v4 & mask) >>> 0) === ((ipv4ToInt(net)! & mask) >>> 0);
  });

/** The eight 16-bit parts of an IPv6 address as browsers write it, or null. */
function ipv6Parts(host: string): number[] | null {
  const dotted = host.match(/^(.*:)(\d+\.\d+\.\d+\.\d+)$/);
  const v4 = dotted ? ipv4ToInt(dotted[2]!) : null;
  if (dotted && v4 === null) return null;
  const s = dotted ? `${dotted[1]}${(v4! >>> 16).toString(16)}:${(v4! & 0xffff).toString(16)}` : host;
  const [head, tail, extra] = s.split('::');
  if (extra !== undefined) return null;
  const list = (p?: string) => (p ? p.split(':').map((x) => (/^[0-9a-f]{1,4}$/.test(x) ? parseInt(x, 16) : NaN)) : []);
  const a = list(head), b = list(tail);
  const all = tail === undefined ? a : [...a, ...Array<number>(Math.max(0, 8 - a.length - b.length)).fill(0), ...b];
  return all.length === 8 && all.every((n) => !Number.isNaN(n)) ? all : null;
}

/** Internal, link-local or multicast, or an ordinary-looking address that wraps a private IPv4 one. */
function isPrivateV6(host: string): boolean {
  const p = ipv6Parts(host);
  if (!p) return true;
  const [a, b, c] = p as [number, number, number];
  const v4 = (hi: number, lo: number) => isPrivateV4(((hi << 16) | lo) >>> 0);
  if (p.slice(0, 5).every((x) => x === 0) && (p[5] === 0 || p[5] === 0xffff)) return v4(p[6]!, p[7]!);
  if (a === 0x64 && b === 0xff9b) return c === 1 || v4(p[6]!, p[7]!);
  if (a === 0x2002) return v4(b, c);
  if (a === 0x2001 && b === 0) return true;
  return (a & 0xfe00) === 0xfc00 || (a & 0xff80) === 0xfe80 || (a & 0xff00) === 0xff00;
}

function isPrivateHost(hostname: string): boolean {
  const host = hostname.replace(/^\[|\]$/g, '').replace(/\.$/, '').toLowerCase();
  if (host.includes(':')) return isPrivateV6(host);
  const v4 = ipv4ToInt(host);
  if (v4 !== null) return isPrivateV4(v4);
  // A name without a dot ("router") only exists on the local network.
  return !host.includes('.') || /\.(localhost|local|internal|lan|home|corp|intranet|home\.arpa)$/.test(host);
}

/**
 * Why a URL must not be fetched from the user's browser, or null if it's fine.
 * Blocks other schemes, unusual ports and anything on the local network, so a
 * phishing link can't make Unmask poke the user's router or other devices.
 * (Hostnames that only *resolve* to private addresses can't be checked from an
 * extension; the fetch carries no cookies, so the risk is limited.)
 */
export function blockedReason(url: string): string | null {
  let u: URL;
  try {
    u = new URL(url);
  } catch {
    return 'Not a valid web address';
  }
  if (u.protocol !== 'http:' && u.protocol !== 'https:') return `Only web links can be traced (this is ${u.protocol})`;
  if (!['', '80', '443', '8080', '8443'].includes(u.port)) return `Port ${u.port} is not allowed`;
  if (isPrivateHost(u.hostname)) return 'Refusing to contact an address on your local network';
  return null;
}
