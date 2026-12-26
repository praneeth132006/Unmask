import { parse as parseDomain } from 'tldts';
import { toASCII, toUnicode } from 'punycode/';

export interface HostInfo {
  host: string;
  /** Registrable domain (eTLD+1), or the host itself for IPs / unknown suffixes. */
  domain: string;
  /** The label left of the public suffix, e.g. "paypal" for paypal.co.uk. */
  label: string;
  suffix: string;
  isIp: boolean;
  isPunycode: boolean;
  /** Unicode form of the host when it is punycode-encoded. */
  unicodeHost: string;
  subdomainDepth: number;
}

/** Accented and non-Latin names in their "xn--" form, so münchen.de and xn--mnchen-3ya.de compare equal. */
function asciiHost(host: string): string {
  // eslint-disable-next-line no-control-regex
  if (/^[\x00-\x7f]*$/.test(host)) return host;
  try {
    return toASCII(host.normalize('NFC'));
  } catch {
    return host;
  }
}

/** A website name written properly in one language: münchen.de, सरकारी.भारत. Mixed alphabets and Latin imitations are not. */
export function isPlainForeignName(unicodeHost: string): boolean {
  return unicodeHost.split('.').every((label) => {
    if (/^[a-z0-9-]*$/i.test(label)) return true;
    const letters = label.replace(/[\p{N}\p{M}-]/gu, '');
    // Accented Latin letters as European languages use them.
    if (/^[a-zß-öø-ÿāăąćĉċčďđēĕėęěĝğġģĥħĩīĭįıĵķĺļľłńņňŋōŏőœŕŗřśŝşšţťŧũūŭůűųŵŷźżžșț]+$/u.test(letters)) return true;
    return SINGLE_SCRIPTS.some((re) => re.test(letters));
  });
}
const SINGLE_SCRIPTS = [/^\p{Script=Devanagari}+$/u, /^\p{Script=Arabic}+$/u, /^\p{Script=Bengali}+$/u, /^\p{Script=Tamil}+$/u, /^\p{Script=Telugu}+$/u, /^\p{Script=Gujarati}+$/u, /^\p{Script=Gurmukhi}+$/u, /^\p{Script=Kannada}+$/u, /^\p{Script=Malayalam}+$/u, /^\p{Script=Thai}+$/u, /^\p{Script=Hebrew}+$/u, /^\p{Script=Hangul}+$/u, /^[\p{Script=Han}\p{Script=Hiragana}\p{Script=Katakana}ー]+$/u, /^\p{Script=Georgian}+$/u, /^\p{Script=Sinhala}+$/u,
  // Cyrillic and Greek share many shapes with Latin, so a name needs at least one letter that Latin has no twin for.
  /^(?=.*[бгдёжзийлпфцчшщъыьэюяґєї])\p{Script=Cyrillic}+$/u, /^(?=.*[βγδζθλμξπσςφψω])\p{Script=Greek}+$/u];

/** Text folded for comparing names: lower case, Latin accents dropped, every script's letters kept. */
export function foldText(text: string): string {
  return text
    .normalize('NFKD')
    .replace(/(\p{Script=Latin})\p{M}+/gu, '$1')
    .normalize('NFC')
    .toLowerCase()
    .replace(/[^\p{L}\p{M}\p{N}]+/gu, ' ')
    .trim();
}

export function hostInfo(hostOrDomain: string): HostInfo {
  const host = asciiHost(hostOrDomain.trim().toLowerCase().replace(/^\[|\]$/g, '').replace(/\.$/, ''));
  const p = parseDomain(host, { allowPrivateDomains: false });
  const isIp = Boolean(p.isIp);
  let domain = isIp ? host : (p.domain ?? host);
  let label = isIp ? '' : (p.domainWithoutSuffix ?? host.split('.')[0] ?? '');
  // Every Microsoft 365 customer gets its own name under onmicrosoft.com: they are different organisations.
  if (domain === 'onmicrosoft.com' && host !== domain) {
    label = host.slice(0, -'.onmicrosoft.com'.length).split('.').pop()!;
    domain = `${label}.onmicrosoft.com`;
  }
  const isPunycode = host.split('.').some((l) => l.startsWith('xn--'));
  let unicodeHost = host;
  if (isPunycode) {
    try {
      unicodeHost = toUnicode(host);
    } catch {
      unicodeHost = host;
    }
  }
  return {
    host,
    domain,
    label,
    suffix: p.publicSuffix ?? '',
    isIp,
    isPunycode,
    unicodeHost,
    subdomainDepth: p.subdomain ? p.subdomain.split('.').length : 0,
  };
}

export function registrableDomain(host: string): string {
  return hostInfo(host).domain;
}

/** True when both hosts belong to the same organisation domain (eTLD+1). */
export function sameOrg(a: string, b: string): boolean {
  if (!a || !b) return false;
  return registrableDomain(a) === registrableDomain(b);
}

/** Percent-decodes text from an email. Malformed escapes ("100%.png") are left as they are instead of throwing. */
export function safeDecode(input: string): string {
  try {
    return decodeURIComponent(input);
  } catch {
    return input.replace(/(?:%[0-9a-f]{2})+/gi, (run) => {
      try {
        return decodeURIComponent(run);
      } catch {
        return run;
      }
    });
  }
}

export function safeUrl(input: string): URL | null {
  try {
    return new URL(input);
  } catch {
    return null;
  }
}

/** The name ends in a real public ending (.com, .co.uk, .top), so it could be a website. */
export function hasKnownEnding(host: string): boolean {
  const p = parseDomain(asciiHost(host.toLowerCase()), { allowPrivateDomains: false });
  return Boolean(p.isIcann && p.domain);
}
