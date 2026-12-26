import type { Finding, LinkFlag, LinkInfo, Severity } from '../core/types';
import type { RawLink } from './content';
import { hostInfo, registrableDomain, safeUrl, sameOrg, safeDecode, hasKnownEnding, isPlainForeignName } from '../lib/domain';
import { detectLookalike } from './lookalike';
import { brandOwningDomain, isBrandDomain } from './brands';

const SHORTENERS = new Set([
  'bit.ly', 'bitly.com', 'tinyurl.com', 't.co', 'goo.gl', 'is.gd', 'ow.ly', 'buff.ly', 'rebrand.ly', 'cutt.ly', 'shorturl.at',
  'rb.gy', 'tiny.cc', 't.ly', 'v.gd', 'bl.ink', 'short.io', 'lnkd.in', 'qrco.de', 's.id', 'shorturl.gg', 'urlz.fr', 'clck.ru', 'surl.li',
]);

/** Free hosting / form / file-sharing services phishing kits like to live on. */
const ABUSED_HOSTS = [
  'firebaseapp.com', 'web.app', 'pages.dev', 'workers.dev', 'netlify.app', 'vercel.app', 'github.io', 'glitch.me', 'repl.co', 'replit.app',
  'weebly.com', 'wixsite.com', 'wix.com', '000webhostapp.com', 'ngrok.io', 'ngrok-free.app', 'trycloudflare.com', 'blogspot.com',
  'sites.google.com', 'docs.google.com', 'forms.gle', 'forms.office.com', 'sway.office.com', 'storage.googleapis.com', 'blob.core.windows.net',
  'r2.dev', 'ipfs.io', 'dweb.link', 'cloudflare-ipfs.com', 'dropboxusercontent.com', 'herokuapp.com', 'onrender.com', 'square.site',
  'godaddysites.com', 'webflow.io', 'framer.app', 'notion.site', 'canva.site', 'typeform.com', 'jotform.com', 'surge.sh', 'translate.goog',
  'azurewebsites.net', 'web.core.windows.net', 'amplifyapp.com', 'appspot.com', 'firebasestorage.googleapis.com', 'pythonanywhere.com', 'gitbook.io',
  'lovable.app', 'telegra.ph', 'jimdosite.com', 'yolasite.com', 'mystrikingly.com', 'carrd.co', 'tilda.ws', 'filesusr.com', 'usrfiles.com',
  'supabase.co', 'backblazeb2.com', 'digitaloceanspaces.com', 'wasabisys.com', 'storage.cloud.google.com', 'cprapid.com', 'start.page', 'b-cdn.net',
];

/** Email service providers whose click-tracking hosts legitimately differ from the link text. */
const TRACKERS = [
  'sendgrid.net', 'list-manage.com', 'mailchimp.com', 'mcusercontent.com', 'mandrillapp.com', 'hubspotlinks.com', 'hs-sites.com',
  'mailgun.org', 'sparkpostmail.com', 'exacttarget.com', 'rs6.net', 'createsend.com', 'cmail19.com', 'cmail20.com', 'klaviyo.com',
  'klclick.com', 'mlsend.com', 'convertkit-mail.com', 'ck.page', 'substack.com', 'beehiiv.com', 'mailjet.com', 'sendibt3.com',
  'brevo.com', 'awstrack.me', 'pstmrk.it', 'customeriomail.com', 'intercom-clicks.com', 'salesforce.com', 'marketo.com', 'mktoweb.com',
  'eloqua.com', 'iterable.com', 'braze.com', 'links.sendinblue.com', 'emltrk.com', 'linktrack.info', 'urldefense.com',
];

const SUSPICIOUS_TLDS = new Set([
  'zip', 'mov', 'xyz', 'top', 'click', 'link', 'country', 'gq', 'ml', 'cf', 'tk', 'ga', 'work', 'support', 'rest', 'fit', 'cam',
  'quest', 'sbs', 'cfd', 'icu', 'buzz', 'monster', 'bond', 'lol', 'shop', 'live', 'online', 'site', 'website', 'info', 'pw', 'cc',
]);

// Not .html/.svg: ordinary web pages end in .html, so they are not "downloads".
const DOWNLOAD_EXT = /\.(exe|scr|msi|bat|cmd|js|vbs|hta|ps1|jar|apk|iso|img|zip|rar|7z|lnk|one|docm|xlsm)(\?|#|$)/i;

function matchesHost(host: string, list: string[]): boolean {
  return list.some((h) => host === h || host.endsWith(`.${h}`));
}

function safeDecodeBase64(s: string): string | null {
  try {
    return atob(s.replace(/-/g, '+').replace(/_/g, '/').padEnd(Math.ceil(s.length / 4) * 4, '='));
  } catch {
    return null;
  }
}

/** A web address carried inside another one: in the path, in any parameter, or in Mandrill's coded one. */
function embeddedUrl(u: URL): string | null {
  const p = u.searchParams.get('p');
  const packed = p ? safeDecodeBase64(p) : null;
  const inside = packed?.match(/https?:\\*\/\\*\/[^"\s]+/)?.[0].replace(/\\+\//g, '/').replace(/\\/g, '');
  if (inside) return inside;
  for (const v of u.searchParams.values()) if (/^https?:\/\//i.test(v)) return v;
  return safeDecode(u.pathname).match(/https?:\/\/.+$/i)?.[0] ?? null;
}

/** Peels off well-known redirect / "safe link" wrappers without making any network request. */
export function unwrapUrl(href: string): { url: string; via: string[] } {
  const via: string[] = [];
  let current = href;
  for (let i = 0; i < 6; i++) {
    const u = safeUrl(current);
    if (!u) break;
    const host = u.hostname.toLowerCase();
    const q = (k: string) => u.searchParams.get(k);
    let next: string | null = null;
    let name = '';

    if (/(^|\.)google\.[a-z.]+$/.test(host) && u.pathname === '/url') {
      next = q('q') ?? q('url');
      name = 'Google redirect';
    } else if (matchesHost(host, ['safelinks.protection.outlook.com'])) {
      next = q('url');
      name = 'Microsoft Safe Links';
    } else if (host === 'urldefense.proofpoint.com' && q('u')) {
      // Only v2 swaps % for - and / for _; v1 carries the plain address.
      next = u.pathname.startsWith('/v1/') ? q('u') : safeDecode(q('u')!.replace(/-/g, '%').replace(/_/g, '/'));
      name = 'Proofpoint URL Defense';
    } else if (host === 'urldefense.com' && u.pathname.startsWith('/v3/__')) {
      const [body = '', tail = ''] = u.href.slice(u.href.indexOf('/v3/__') + 6).split('__;');
      // v3 swaps some characters for * and keeps the originals, in order, after the address.
      const kept = [...(safeDecodeBase64(tail.split('!!')[0] ?? '') ?? '')];
      next = body.replace(/\*/g, () => kept.shift() ?? '*');
      name = 'Proofpoint URL Defense';
    } else if ((host === 'l.facebook.com' || host === 'lm.facebook.com' || host === 'l.instagram.com') && q('u')) {
      next = q('u');
      name = 'Facebook link shim';
    } else if (matchesHost(host, ['youtube.com']) && u.pathname === '/redirect') {
      next = q('q');
      name = 'YouTube redirect';
    } else if (matchesHost(host, ['linkedin.com']) && u.pathname.startsWith('/redir')) {
      next = q('url');
      name = 'LinkedIn redirect';
    } else if (matchesHost(host, ['linkprotect.cudasvc.com']) && q('a')) {
      next = q('a');
      name = 'Barracuda Link Protection';
    } else if (matchesHost(host, ['secure-web.cisco.com', 'mandrillapp.com', 'ctp.trendmicro.com', 'protect.checkpoint.com', 'protection.sophos.com', 'shared.outlook.inky.com', 'nam.safelink.emails.azure.net']) && embeddedUrl(u)) {
      next = embeddedUrl(u);
      name = `link checker or tracker (${registrableDomain(host)})`;
    } else if (/(^|\.)google\.[a-z.]+$/.test(host) && /^\/amp\/(?:s\/)?[^/]+\./.test(u.pathname)) {
      next = `https://${u.pathname.replace(/^\/amp\/(?:s\/)?/, '')}${u.search}`;
      name = 'Google AMP';
    } else if (host.endsWith('.cdn.ampproject.org') && /^\/[a-z]\/(?:s\/)?[^/]+\./.test(u.pathname)) {
      next = `https://${u.pathname.replace(/^\/[a-z]\/(?:s\/)?/, '')}${u.search}`;
      name = 'Google AMP';
    } else if (matchesHost(host, ['protect.mimecast.com', 'mimecastprotect.com']) && /^[a-z0-9.-]+\.[a-z]{2,}$/i.test(q('domain') ?? '')) {
      // Mimecast hides the address but shows its domain.
      next = `https://${q('domain')}/`;
      name = 'Mimecast (full address hidden)';
    } else if (host === 'slack-redir.net') {
      next = q('url');
      name = 'Slack redirect';
    } else {
      // Generic open-redirect parameters (?url=https://…)
      for (const key of ['url', 'u', 'target', 'dest', 'destination', 'redirect', 'redirect_uri', 'redirect_url', 'redir', 'goto', 'link', 'next', 'continue', 'r']) {
        const v = q(key);
        if (v && /^https?:\/\//i.test(v) && safeUrl(v)) {
          next = v;
          name = `redirect parameter on ${registrableDomain(host)}`;
          break;
        }
      }
    }
    if (!next || next === current || !safeUrl(next)) break;
    via.push(name);
    current = next;
  }
  return { url: current, via };
}

/** File names whose extension happens to be a country domain: CLAUDE.md (Moldova), setup.py (Paraguay). */
const FILE_EXT = /^(md|py|js|ts|jsx|tsx|sh|rs|go|pl|rb|cs|cc|cpp|h|java|kt|swift|php|json|yml|yaml|toml|ini|cfg|conf|lock|txt|csv|log|sql|pdf|doc|docx|xls|xlsx|ppt|pptx|zip|rar|gz|tar|mov|mp4|mp3|wav|png|jpg|jpeg|gif|svg|webp|exe|dll|app|dmg|iso|apk|ipynb|env)$/i;

/**
 * Websites written without https:// ("sign in at paypa1-secure.top/login"). Mail and chat apps turn them
 * into links, so they are checked like links. Email addresses, file names and typing slips are left out.
 */
export function bareLinks(text: string): string[] {
  const out = new Set<string>();
  for (const m of text.matchAll(/(?<![\p{L}\p{N}@./_:=%-])((?:[\p{L}\p{N}][\p{L}\p{M}\p{N}-]{0,62}\.){1,8}[\p{L}\p{M}]{2,24})(?::\d{2,5})?([/?#][^\s<>"')\]]*)?(?![\p{L}\p{N}@-])/gu)) {
    const host = m[1]!;
    const path = m[2] ?? '';
    const labels = host.split('.');
    const tld = labels[labels.length - 1]!;
    // "report.pdf" is a file; "Thanks.It" is a missing space.
    if (!path && labels.length === 2 && FILE_EXT.test(tld)) continue;
    if (!path && /^\p{Lu}/u.test(tld) && !/^\p{Lu}+$/u.test(host.replace(/[^\p{L}]/gu, ''))) continue;
    if (!hasKnownEnding(host)) continue;
    out.add(`https://${m[0].replace(/[.,;:!?]+$/, '')}`);
    if (out.size >= 200) break;
  }
  return [...out];
}

/** Extracts a domain-looking token from visible link text ("www.paypal.com/signin" → "www.paypal.com"). */
function domainInText(text: string): string | null {
  const t = text.trim();
  // "CLAUDE.md", "setup.py": a bare file name, not a website.
  const bare = t.match(/^([\w-]+)\.([a-z0-9]+)$/i);
  if (bare && FILE_EXT.test(bare[2]!)) return null;
  const m = t.match(/^(?:https?:\/\/)?((?:[a-z0-9\u00a1-\uffff-]+\.)+[a-z\u00a1-\uffff]{2,})(?:[/:?#]|\s|$)/i);
  if (!m) return null;
  const host = m[1]!.toLowerCase();
  const info = hostInfo(host);
  return info.suffix ? host : null;
}

const SEVERITY_ORDER: Severity[] = ['good', 'info', 'low', 'medium', 'high', 'critical'];

interface FlagSpec {
  severity: Severity;
  points: number;
  title: string;
}

const FLAG_SPECS: Record<string, FlagSpec> = {
  'dangerous-scheme': { severity: 'critical', points: 30, title: 'Link runs code or embeds data instead of opening a website' },
  'text-mismatch': { severity: 'high', points: 25, title: 'Link text shows one website but goes to another' },
  'lookalike': { severity: 'critical', points: 35, title: 'Link goes to a domain imitating a well-known brand' },
  'brand-in-domain': { severity: 'high', points: 18, title: 'Link domain uses a brand name it does not own' },
  'punycode': { severity: 'high', points: 20, title: 'Link uses an internationalised (punycode) domain' },
  'foreign-name': { severity: 'info', points: 0, title: 'Link uses a website name with accents or in another alphabet' },
  'userinfo': { severity: 'high', points: 25, title: 'Link hides its real host behind an @ sign' },
  'ip-host': { severity: 'high', points: 20, title: 'Link points straight at an IP address' },
  'shortener': { severity: 'medium', points: 10, title: 'Link uses a URL shortener that hides the destination' },
  // Weak on its own: Typeform, Google Forms and Notion are used by real companies every day.
  'abused-host': { severity: 'low', points: 5, title: 'Link goes to a free hosting or forms service (also popular with phishers)' },
  'open-redirect': { severity: 'low', points: 4, title: 'Link bounces through a redirect on an unrelated site' },
  'download': { severity: 'medium', points: 8, title: 'Link downloads a risky file type' },
  'tracker-mismatch': { severity: 'low', points: 3, title: 'Link goes through a mail tracking service, so the final site is unknown' },
  'suspicious-tld': { severity: 'low', points: 6, title: 'Link uses a domain ending that is popular with scammers' },
  'many-subdomains': { severity: 'low', points: 5, title: 'Link has an unusually long chain of subdomains' },
  'odd-port': { severity: 'low', points: 5, title: 'Link uses a non-standard port' },
  'no-https': { severity: 'low', points: 3, title: 'Link is not encrypted (http://)' },
  // Phishing kits read the victim's address from the link to pre-fill a fake login page.
  'victim-email': { severity: 'high', points: 18, title: 'Link carries an email address, hidden, for a pre-filled login page' },
  'bulk-kit': { severity: 'medium', points: 20, title: 'Link has the shape made by a bulk scam-mailing kit' },
  'encoded-email': { severity: 'medium', points: 10, title: 'Link carries an email address in encoded form' },
};

/**
 * Tracking links made by mass-mailing kits that keep appearing in collected scam email, on ever-changing websites:
 * /4hccDZ2530olMP232bocguwqehc551DGXA and /suwzk.php?32=25a08da9e0e3c977a_52
 */
const BULK_KIT = /^\/(?:rd\/)?[0-9a-z][A-Za-z]{4,7}\d{3,6}[A-Za-z]{4,6}\d{2,4}[a-z]{9,16}\d{2,6}[A-Za-z0-9]{0,24}$/;
const BULK_KIT_PHP = /^\/[a-z0-9]{5}\.php$/;
const isBulkKit = (u: URL) => BULK_KIT.test(u.pathname) || (BULK_KIT_PHP.test(u.pathname) && /^\?32=[0-9a-z_]{12,}/i.test(u.search));

const EMAIL_RE = /[\w.+-]+@[\w-]+(?:\.[\w-]+)+/;

function tryBase64(token: string): string {
  try {
    const b = atob(token.replace(/-/g, '+').replace(/_/g, '/').padEnd(Math.ceil(token.length / 4) * 4, '='));
    return /^[\x20-\x7e]+$/.test(b) ? b : '';
  } catch {
    return '';
  }
}

/** An email address hidden in a URL part, plain or base64. */
export function hiddenEmail(part: string): { address: string; encoded: boolean } | null {
  // Long enough for any real link; the patterns below are slow on very long runs.
  const text = safeDecode(part.slice(0, 4096));
  const plain = text.match(EMAIL_RE)?.[0];
  if (plain) return { address: plain, encoded: false };
  // Base64 may contain "/", which is also the path separator, so try the whole run and its segments.
  const runs = text.match(/[A-Za-z0-9+/_-]{16,}={0,2}/g) ?? [];
  for (const token of [...runs, ...runs.flatMap((r) => r.split('/'))].filter((t) => t.length >= 16)) {
    const address = tryBase64(token).match(EMAIL_RE)?.[0];
    if (address) return { address, encoded: true };
  }
  return null;
}

/** The plain-language title of a link flag, e.g. for "suspicious-tld". */
export function linkFlagTitle(id: string): string | null {
  return FLAG_SPECS[id]?.title ?? null;
}

function flag(id: keyof typeof FLAG_SPECS, label: string): LinkFlag {
  return { id, severity: FLAG_SPECS[id]!.severity, label };
}

/** Paths click-tracking servers use: /click, /track, /redirect, /ls/click, /c/…, /r/… */
const CLICK_PATH = /\/(?:click|clicks|track|tracking|trk|redirect|redir|ls\/click|c|r|l|link|go|out)(?:[/?.]|$)|[?&](?:q|url|u|redirect|target)=/i;

/** Unmask's own website, which lives on a hosting service scammers use too. */
function isOwnSite(u: URL | null): boolean {
  return u?.hostname === 'praneeth132006.github.io' && /^\/Unmask(?:\/|$)/i.test(u.pathname);
}

/** `senderDomain` lets the sender's own click-tracking redirects pass without a warning. */
export function inspectLink(raw: RawLink, senderDomain = ''): LinkInfo {
  const flags: LinkFlag[] = [];
  const scheme = (raw.href.match(/^([a-z][a-z0-9+.-]*):/i)?.[1] ?? '').toLowerCase();

  if (scheme === 'javascript' || scheme === 'data' || scheme === 'vbscript') {
    flags.push(flag('dangerous-scheme', `${scheme}: link`));
    return { href: raw.href, text: raw.text, resolved: raw.href, unwrappedVia: [], host: '', domain: '', scheme, source: raw.source, origin: raw.origin, flags };
  }

  const { url: resolved, via } = unwrapUrl(raw.href);
  const u = safeUrl(resolved);
  const host = u?.hostname.toLowerCase().replace(/^\[|\]$/g, '') ?? '';
  const info = hostInfo(host);
  const domain = info.domain;

  const originalHost = safeUrl(raw.href)?.hostname.toLowerCase() ?? '';
  const ownRedirect = senderDomain !== '' && sameOrg(originalHost, senderDomain);
  if (via.some((v) => v.startsWith('redirect parameter')) && !ownRedirect) flags.push(flag('open-redirect', via.join(' → ')));
  if (u && (u.username || u.password)) flags.push(flag('userinfo', `real host is ${host}`));
  if (info.isIp) flags.push(flag('ip-host', host));
  if (info.isPunycode) flags.push(flag(isPlainForeignName(info.unicodeHost) && !detectLookalike(host) ? 'foreign-name' : 'punycode', `${host} displays as ${info.unicodeHost}`));

  const look = host ? detectLookalike(host) : null;
  if (look) {
    if (look.kind === 'homoglyph' || look.kind === 'typo') flags.push(flag('lookalike', `${host} ${look.explanation} (${look.brand.name})`));
    else flags.push(flag('brand-in-domain', `${host} ${look.explanation}`));
  }

  // A company's own short links and hosting (lnkd.in in LinkedIn mail, docs.google.com in Google mail).
  const senderBrand = senderDomain ? brandOwningDomain(registrableDomain(senderDomain)) : null;
  const ownService = sameOrg(host, senderDomain) || (senderBrand !== null && isBrandDomain(senderBrand, domain));
  if (!ownService && (SHORTENERS.has(host) || SHORTENERS.has(domain))) flags.push(flag('shortener', host));
  if (!ownService && matchesHost(host, ABUSED_HOSTS) && !isOwnSite(u)) flags.push(flag('abused-host', host));
  if (info.suffix && SUSPICIOUS_TLDS.has(info.suffix.split('.').pop()!)) flags.push(flag('suspicious-tld', `.${info.suffix}`));
  if (info.subdomainDepth >= 4) flags.push(flag('many-subdomains', host));
  if (u?.port && !['80', '443'].includes(u.port)) flags.push(flag('odd-port', `port ${u.port}`));
  if (u && DOWNLOAD_EXT.test(u.pathname)) flags.push(flag('download', u.pathname.split('/').pop() ?? u.pathname));
  if (u?.protocol === 'http:' && !info.isIp) flags.push(flag('no-https', host));

  if (u && isBulkKit(u)) flags.push(flag('bulk-kit', host));

  if (u) {
    const viaTrackerHost = matchesHost(originalHost, TRACKERS) || matchesHost(host, TRACKERS);
    const inFragment = u.hash.length > 1 ? hiddenEmail(u.hash.slice(1)) : null;
    const inPath = !inFragment && !ownService && !viaTrackerHost ? hiddenEmail(`${u.pathname}${u.search}`) : null;
    if (inFragment) flags.push(flag('victim-email', `${inFragment.encoded ? 'encoded ' : ''}${inFragment.address} after the # in ${host}`));
    else if (inPath?.encoded) flags.push(flag('encoded-email', `${inPath.address} encoded in the ${host} link`));
  }

  const shown = domainInText(raw.text);
  if (shown && host && !sameOrg(shown, host)) {
    const viaTracker = matchesHost(originalHost, TRACKERS) || matchesHost(host, TRACKERS);
    // Newsletters name a site ("Dilbert.com") and link through the sender's own click tracker.
    // Not when the text names a well-known brand the sender doesn't own: that is how look-alike senders phish.
    const ownClickTracker = ownService && CLICK_PATH.test(u ? `${u.pathname}${u.search}` : '') && (!brandOwningDomain(registrableDomain(shown)) || senderBrand !== null);
    if (viaTracker || ownClickTracker || SHORTENERS.has(domain)) flags.push(flag('tracker-mismatch', `shows ${shown}, goes via ${host}`));
    else flags.push(flag('text-mismatch', `shows ${shown}, really goes to ${host}`));
  }

  flags.sort((a, b) => SEVERITY_ORDER.indexOf(b.severity) - SEVERITY_ORDER.indexOf(a.severity));
  return { href: raw.href, text: raw.text, resolved, unwrappedVia: via, host, domain, scheme, source: raw.source, origin: raw.origin, flags };
}

/** More links than any real email; the rest are left unchecked and the report says so. */
export const MAX_LINKS = 2000;

/** Inspects every link and aggregates flags into one finding per flag type. */
export function analyzeLinks(rawLinks: RawLink[], senderDomain = ''): { links: LinkInfo[]; findings: Finding[] } {
  const unique = new Map<string, RawLink>();
  for (const l of rawLinks) {
    // The same address found in two places (a PDF's link and a QR code in it) is listed for each.
    const key = `${l.href}\u0000${l.text}\u0000${l.origin ? `${l.source}:${l.origin}` : ''}`;
    if (!unique.has(key)) unique.set(key, l);
  }
  const links = [...unique.values()].slice(0, MAX_LINKS).map((l) => inspectLink(l, senderDomain));

  const byFlag = new Map<string, LinkFlag[]>();
  const indexesByFlag = new Map<string, number[]>();
  links.forEach((link, i) => {
    for (const f of link.flags) {
      const sameFlag = byFlag.get(f.id);
      if (sameFlag) sameFlag.push(f);
      else byFlag.set(f.id, [f]);
      const at = indexesByFlag.get(f.id);
      if (!at) indexesByFlag.set(f.id, [i]);
      else if (at[at.length - 1] !== i) at.push(i);
    }
  });

  const findings: Finding[] = [];
  for (const [id, flags] of byFlag) {
    const spec = FLAG_SPECS[id];
    if (!spec) continue;
    const examples = [...new Set(flags.map((f) => f.label))];
    // A couple of extra points when the same problem repeats, capped so one issue can't dominate.
    const points = Math.min(spec.points + (flags.length - 1) * 2, spec.points + 8);
    findings.push({
      id: `link-${id}`,
      category: 'links',
      severity: spec.severity,
      points,
      title: flags.length > 1 ? `${spec.title} (${flags.length} links)` : spec.title,
      target: { kind: 'links', indexes: indexesByFlag.get(id) ?? [] },
      detail: examples.slice(0, 3).join('; ') + (examples.length > 3 ? `; +${examples.length - 3} more` : ''),
    });
  }
  return { links, findings };
}
