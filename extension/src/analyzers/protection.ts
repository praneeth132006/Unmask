/**
 * Your protection list: the brands you actually use (your bank), the people
 * scammers might pretend to be (your boss, your parents), and senders you
 * trust. Anything imitating them gets the strongest warnings. The list lives
 * only in this browser and can be exported to a file and imported on another
 * computer, so one person can set it up for a family or a small team.
 */
import { getDomain } from 'tldts';
import type { Finding, LinkInfo, ParsedEmail, AuthSummary } from '../core/types';
import { FREE_MAIL_DOMAINS, senderClaim, type Brand } from './brands';
import { PLATFORMS } from './techniques';
import { detectLookalike } from './lookalike';
import { normalizeName, type SenderHistory } from './history';
import { foldText, registrableDomain } from '../lib/domain';

export interface ProtectedBrand {
  name: string;
  /** The brand's real domains, e.g. ["hdfcbank.com", "hdfc.bank.in"]. */
  domains: string[];
}

export interface ProtectedContact {
  name: string;
  /** Every real address this person writes from. */
  addresses: string[];
}

export interface ProtectionList {
  version: 1;
  /** Shown after an import, e.g. "Sharma family" or "Acme finance team". */
  label?: string;
  brands: ProtectedBrand[];
  contacts: ProtectedContact[];
  /** Trusted senders: full addresses ("anna@acme.com") or whole domains ("acme.com"). */
  trusted: string[];
}

export const MAX_BRANDS = 500;
export const MAX_PEOPLE = 500;

export const EMPTY_PROTECTION: ProtectionList = { version: 1, brands: [], contacts: [], trusted: [] };

const clean = (s: unknown) => (typeof s === 'string' ? s.trim() : '');
/** The website in whatever was pasted: "https://www.bank.com:443/login", "info@bank.com", "*.bank.com", "bücher.de". */
function cleanDomain(s: string): string {
  const host = clean(s).toLowerCase().replace(/^\w+:\/\//, '').replace(/[/?#].*$/, '').replace(/^.*@/, '').replace(/:\d+$/, '').replace(/^\*?\.?(?:www\.)?/, '').replace(/\.$/, '');
  if (/^[\x00-\x7f]*$/.test(host)) return host;
  try { return new URL(`https://${host}`).hostname; } catch { return host; }
}
/** "co.uk", "github.io" or "gmail.com" as a company would trust or protect everyone who uses it. */
const tooWide = (d: string) => !getDomain(d, { allowPrivateDomains: true }) || FREE_MAIL_DOMAINS.has(registrableDomain(d));
const cleanTrust = (t: string) => (EMAIL.test(t) ? t : cleanDomain(t.replace(/^@/, '')));
const EMAIL = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const DOMAIN = /^(?:[a-z0-9-]+\.)+(?:[a-z]{2,}|xn--[a-z0-9-]+)$/i;

/** Validates and tidies a list from storage or an imported file. Unknown or malformed entries are dropped. */
export function sanitizeProtection(input: unknown): ProtectionList {
  const o = (input && typeof input === 'object' ? input : {}) as Record<string, unknown>;
  const arr = (v: unknown) => (Array.isArray(v) ? v : []);
  const brands = arr(o.brands)
    .map((b) => ({ name: clean((b as ProtectedBrand)?.name).slice(0, 80), domains: arr((b as ProtectedBrand)?.domains).map((d) => cleanDomain(String(d))).filter((d) => DOMAIN.test(d) && !tooWide(d)).slice(0, 20) }))
    .filter((b) => b.name && b.domains.length)
    .slice(0, MAX_BRANDS);
  const contacts = arr(o.contacts)
    .map((c) => ({ name: clean((c as ProtectedContact)?.name).slice(0, 80), addresses: arr((c as ProtectedContact)?.addresses).map((a) => clean(String(a)).toLowerCase()).filter((a) => EMAIL.test(a)).slice(0, 20) }))
    .filter((c) => c.name && c.addresses.length)
    .slice(0, MAX_PEOPLE);
  const trusted = [...new Set(arr(o.trusted).map((t) => cleanTrust(clean(String(t)).toLowerCase())).filter((t) => EMAIL.test(t) || (DOMAIN.test(t) && !tooWide(t))))].slice(0, 500);
  const label = clean(o.label).slice(0, 80) || undefined;
  return { version: 1, ...(label ? { label } : {}), brands, contacts, trusted };
}

/**
 * Rows copied from a spreadsheet: a name and one or more domains or addresses, separated by commas, tabs or
 * semicolons. A supplier's address gives its domain; an address at Gmail or Outlook is kept as a person.
 */
export function parseSupplierRows(text: string): { list: ProtectionList; skipped: string[] } {
  const brands: ProtectedBrand[] = [], contacts: ProtectedContact[] = [], skipped: string[] = [];
  for (const row of text.split(/\r?\n/).filter((l) => l.trim())) {
    const cells = [...row.matchAll(/"((?:[^"]|"")*)"|([^",;\t]+)/g)].map((m) => clean((m[1] ?? m[2] ?? '').replace(/""/g, '"'))).filter(Boolean);
    const isValue = (c: string) => EMAIL.test(c) || DOMAIN.test(cleanDomain(c));
    const values = cells.filter(isValue);
    const name = cells.find((c) => !isValue(c) && /\p{L}/u.test(c)) ?? '';
    const mails = values.filter((v) => EMAIL.test(v) && tooWide(cleanDomain(v)));
    const domains = [...new Set(values.map(cleanDomain).filter((d) => DOMAIN.test(d) && !tooWide(d)))];
    if (!name || (!mails.length && !domains.length)) skipped.push(row.trim().slice(0, 60));
    if (name && domains.length) brands.push({ name, domains });
    if (name && mails.length) contacts.push({ name, addresses: mails });
  }
  // The heading row of a spreadsheet isn't a mistake.
  if (skipped[0] && /\b(?:name|company|supplier|email|domain|website)\b/i.test(skipped[0]) && text.trimStart().startsWith(skipped[0])) skipped.shift();
  return { list: sanitizeProtection({ brands, contacts }), skipped };
}

/** Adds an imported list to the current one, without duplicates. */
export function mergeProtection(a: ProtectionList, b: ProtectionList): ProtectionList {
  const brands = [...a.brands];
  for (const nb of b.brands) {
    const same = brands.find((x) => x.name.toLowerCase() === nb.name.toLowerCase());
    if (same) same.domains = [...new Set([...same.domains, ...nb.domains])];
    else brands.push(nb);
  }
  const contacts = [...a.contacts];
  for (const nc of b.contacts) {
    const same = contacts.find((x) => normalizeName(x.name) === normalizeName(nc.name));
    if (same) same.addresses = [...new Set([...same.addresses, ...nc.addresses])];
    else contacts.push(nc);
  }
  return sanitizeProtection({ version: 1, label: a.label ?? b.label, brands, contacts, trusted: [...a.trusted, ...b.trusted] });
}

/**
 * The organisation's list on top of the user's own. A company or person the organisation named keeps only the
 * addresses it gave: otherwise an employee tricked into "adding" the boss's new address would switch the warning
 * off. Its entries also come first, so a long personal list can't push them out.
 */
export function withManaged(own: ProtectionList, managed: ProtectionList): ProtectionList {
  const o = withoutManaged(own, managed);
  return {
    version: 1,
    ...(own.label ?? managed.label ? { label: own.label ?? managed.label } : {}),
    brands: [...managed.brands, ...o.brands],
    contacts: [...managed.contacts, ...o.contacts],
    trusted: [...new Set([...managed.trusted, ...o.trusted])],
  };
}

/** The user's own entries, less those the organisation already set. */
export function withoutManaged(own: ProtectionList, managed: ProtectionList): ProtectionList {
  const brands = new Set(managed.brands.map((b) => foldText(b.name)));
  const people = new Set(managed.contacts.map((c) => normalizeName(c.name)));
  return { ...own, brands: own.brands.filter((b) => !brands.has(foldText(b.name))), contacts: own.contacts.filter((c) => !people.has(normalizeName(c.name))) };
}

/** What in a list can't be used, in words its author can act on. */
export function protectionProblems(input: unknown): string[] {
  if (input === undefined || input === null) return [];
  if (typeof input !== 'object' || Array.isArray(input)) return ['The list couldn’t be read: it isn’t valid JSON.'];
  const o = input as Record<string, unknown>;
  const used = sanitizeProtection(input);
  const out: string[] = [];
  for (const [key, field, what, max] of [['brands', 'domains', 'domain', MAX_BRANDS], ['contacts', 'addresses', 'email address', MAX_PEOPLE]] as const) {
    if (o[key] !== undefined && !Array.isArray(o[key])) { out.push(`“${key}” must be a list.`); continue; }
    const given = (o[key] ?? []) as Record<string, unknown>[];
    for (const e of given.slice(0, max)) {
      const one = sanitizeProtection({ [key]: [e] })[key];
      const name = clean(e?.name) || 'An entry without a name';
      if (!one.length) out.push(`${name} was skipped: it needs a name and “${field}”, a list with at least one valid ${what}.`);
    }
    if (given.length > max) out.push(`Only the first ${max} of ${given.length} ${key} are used.`);
  }
  if (o.trusted !== undefined && !Array.isArray(o.trusted)) out.push('“trusted” must be a list.');
  else {
    const given = (o.trusted ?? []) as unknown[];
    const bad = given.map((t) => clean(String(t)).toLowerCase()).filter((t) => !sanitizeProtection({ trusted: [t] }).trusted.length);
    if (bad.length) out.push(`Not an address or domain: ${bad.slice(0, 5).join(', ')}.`);
    if (given.length > 500) out.push(`Only the first 500 of ${given.length} trusted senders are used.`);
  }
  if (!out.length && !used.brands.length && !used.contacts.length && !used.trusted.length) out.push('The list is empty.');
  return out;
}

const GENERIC_WORDS = new Set(['national', 'correos', 'banque', 'credit', 'american', 'british', 'canadian', 'australian', 'european', 'general', 'international', 'insurance', 'central', 'federal', 'university', 'college', 'building', 'express', 'digital', 'services', 'company']);

/** A protected brand as a Brand, so the look-alike detector can watch for it. */
export function asBrand(b: ProtectedBrand): Brand {
  const keywords = new Set<string>();
  const words = foldText(b.name).split(' ').filter(Boolean);
  const compact = words.join('');
  if (/^[a-z0-9]{3,}$/.test(compact)) keywords.add(compact);
  // The first word alone ("Acme" in "Acme Payroll", "banco") also names other companies, so it counts only
  // when it is long and distinctive.
  const first = words[0];
  if (first && /^[a-z0-9]{7,}$/.test(first) && !GENERIC_WORDS.has(first)) keywords.add(first);
  for (const d of b.domains) {
    const label = d.split('.')[0]!;
    if (label.length >= 3) keywords.add(label);
  }
  return { name: b.name, keywords: [...keywords], domains: b.domains.map(registrableDomain) };
}

function nameWords(s: string): string[] {
  return normalizeName(s).split(' ').filter(Boolean);
}

const TITLES = new Set(['ceo', 'cfo', 'cto', 'coo', 'hr', 'dr', 'mr', 'mrs', 'ms', 'miss', 'sir', 'prof', 'md', 'director', 'manager', 'mum', 'mom', 'dad']);

/** The display name uses every word of the contact's name ("Rahul Sharma (CEO)" uses "Rahul Sharma"). */
function usesContactName(display: string, contact: string): boolean {
  // "Priya Menon (CEO)" on the list means Priya Menon: a scammer won't copy the note in brackets.
  const all = nameWords(contact.replace(/\([^)]*\)|\[[^\]]*\]/g, ' '));
  const named = all.filter((w) => !TITLES.has(w));
  const want = named.length ? named : all;
  if (!want.length || (want.length === 1 && want[0]!.length < 5)) return false;
  const have = new Set(nameWords(display));
  return want.every((w) => have.has(w));
}

function mentions(text: string, brand: ProtectedBrand): boolean {
  const name = foldText(brand.name);
  return name.length >= 3 && ` ${foldText(text)} `.includes(` ${name} `);
}

export interface TrustSuggestion {
  address: string;
  name: string;
  /** Emails from this address signed by its own domain. */
  verified: number;
}

/**
 * Senders worth trusting in one click: they email you often, and most of those
 * emails carried a valid signature from their own domain, so the address is
 * really theirs. High-risk emails never enter the history, and addresses
 * already on the list are skipped.
 */
export function suggestTrusted(history: SenderHistory, list: ProtectionList, minVerified = 3, limit = 25): TrustSuggestion[] {
  const known = new Set([...list.trusted, ...list.contacts.flatMap((c) => c.addresses)]);
  return Object.values(history.senders)
    .map((r) => {
      const verified = Object.entries(r.traits?.dkim ?? {}).reduce((n, [signers, count]) => (signers.split(',').includes(r.domain) ? n + count : n), 0);
      return { address: r.address, name: r.name, verified, count: r.count };
    })
    .filter((r) => r.verified >= minVerified && r.verified * 2 > r.count && !known.has(r.address) && !isTrusted(list, r.address))
    .sort((a, b) => b.verified - a.verified)
    .slice(0, limit)
    .map(({ address, name, verified }) => ({ address, name, verified }));
}

export function isTrusted(list: ProtectionList, address: string): boolean {
  const a = address.toLowerCase();
  const domain = registrableDomain(a.split('@')[1] ?? '');
  return list.trusted.some((t) => t === a || (!t.includes('@') && (t === domain || a.endsWith(`@${t}`) || a.endsWith(`.${t}`))));
}

/** The email really comes from its From domain: DMARC passed, or a DKIM signature from that domain. */
function authenticated(auth: AuthSummary, fromDomain: string): boolean | null {
  if (!auth.raw) return null;
  const org = registrableDomain(fromDomain);
  if (auth.dmarc === 'pass' || auth.dkimDomains.some((d) => registrableDomain(d) === org)) return true;
  // "none" means nobody checked (internal company mail looks like this), which is not a failure.
  return [auth.dmarc, auth.spf, auth.dkim].includes('fail') ? false : null;
}

export function protectionFindings(email: ParsedEmail, auth: AuthSummary, links: LinkInfo[], list: ProtectionList): Finding[] {
  const from = email.from;
  if (!from?.address) return [];
  const findings: Finding[] = [];
  const address = from.address.toLowerCase();
  const org = registrableDomain(from.domain);
  const sender = { kind: 'sender' } as const;

  const verified = authenticated(auth, from.domain) === true;
  const trusted = verified && isTrusted(list, address);
  // Mail from your own organisation, and services that really do send for other companies.
  const internal = authenticated(auth, from.domain) !== false && !FREE_MAIL_DOMAINS.has(org) && email.to.length > 0 && email.to.some((t) => registrableDomain(t.domain) === org);
  const platform = auth.dmarc === 'pass' && PLATFORMS.has(org);
  // A domain already on the list belongs to someone you named, so it can't be imitating someone else on it.
  const listed = authenticated(auth, from.domain) !== false && [...list.brands.flatMap((b) => b.domains), ...list.trusted].some((d) => !d.includes('@') && (org === registrableDomain(d)));
  const viaPlatform = (name: string): Finding => ({
    id: 'protected-via-platform',
    category: 'sender',
    severity: 'low',
    points: 4,
    target: sender,
    title: `Uses the name ${name}, sent through ${org}`,
    detail: `${org} really sent this, and many companies bill through it. Anyone can open an account there under any name, so compare the bank details with an earlier invoice before you pay.`,
  });

  // People you protect.
  for (const c of list.contacts) {
    if (c.addresses.includes(address) || trusted) continue;
    if (!usesContactName(senderClaim(from.name, from.domain), c.name)) continue;
    if (platform) {
      findings.push(viaPlatform(c.name));
      break;
    }
    findings.push({
      id: 'protected-contact',
      category: 'sender',
      severity: 'critical',
      points: 40,
      target: sender,
      title: `Pretends to be ${c.name}, who is on your protection list`,
      detail: `${c.name} writes from ${c.addresses.join(', ')}. This came from ${from.address}. Check with them by phone before you do anything it asks.`,
      plain: `It pretends to be ${c.name}, but it isn’t from ${c.name}’s real address.`,
    });
    break;
  }

  // Brands you protect: named in the sender or subject, or imitated by a domain.
  const brands = list.brands.map(asBrand);
  list.brands.forEach((b, i) => {
    const brand = brands[i]!;
    if (brand.domains.some((d) => org === d || org.endsWith(`.${d}`)) || trusted || internal) return;
    const claims = mentions(senderClaim(from.name, from.domain), b);
    if (claims && platform) {
      findings.push(viaPlatform(b.name));
    } else if (!claims && mentions(email.subject, b)) {
      // Colleagues and customers write about your suppliers all day. Naming one in a subject is no claim to be them.
      if (platform || listed || /^\s*(?:re|fwd?|aw|wg|tr|rv|enc)\s*:/i.test(email.subject)) return;
      const faked = auth.dmarc === 'fail';
      findings.push({
        id: 'protected-brand-mentioned',
        category: 'sender',
        severity: faked ? 'high' : 'low',
        points: faked ? 20 : 8,
        target: sender,
        title: `The subject names ${b.name}, but the email isn’t from them`,
        detail: `${b.name} sends from ${b.domains.join(', ')}. This came from ${org}. That is normal for a colleague or customer, and a warning sign if it claims to be ${b.name}.`,
      });
    } else if (claims) {
      findings.push({
        id: 'protected-brand',
        category: 'sender',
        severity: 'critical',
        points: 35,
        target: sender,
        title: `Claims to be ${b.name}, but isn't from ${b.domains[0]}`,
        detail: `${b.name} is on your protection list and only sends from ${b.domains.join(', ')}. This came from ${org}.`,
        plain: `It pretends to be ${b.name}, but ${b.name} didn’t send it.`,
      });
    }
  });
  const senderLook = trusted || listed || internal ? null : detectLookalike(from.domain, brands);
  if (senderLook && !findings.some((f) => f.id === 'protected-brand')) {
    findings.push({
      id: 'protected-lookalike',
      category: 'sender',
      severity: 'critical',
      points: 40,
      target: sender,
      title: `Sender domain imitates ${senderLook.brand.name}, which is on your protection list`,
      detail: `${from.domain} ${senderLook.explanation}. ${senderLook.brand.name} sends from ${senderLook.brand.domains.join(', ')}.`,
      plain: `It pretends to be ${senderLook.brand.name}, but ${senderLook.brand.name} didn’t send it.`,
    });
  }
  const linkHits = links.map((l, i) => ({ i, look: l.host && !(verified && l.domain === org && (trusted || listed)) ? detectLookalike(l.host, brands) : null })).filter((x) => x.look);
  if (linkHits.length) {
    const first = linkHits[0]!.look!;
    findings.push({
      id: 'protected-link-lookalike',
      category: 'links',
      severity: 'critical',
      points: 40,
      target: { kind: 'links', indexes: linkHits.map((x) => x.i) },
      title: `Link imitates ${first.brand.name}, which is on your protection list`,
      detail: `${links[linkHits[0]!.i]!.host} ${first.explanation}. The real site is ${first.brand.domains[0]}.`,
      plain: `A link leads to a fake copy of ${first.brand.name}’s website.`,
    });
  }

  // Trusted senders: reassurance only when the email is verified to come from them.
  if (isTrusted(list, address)) {
    const ok = authenticated(auth, from.domain);
    if (ok === true) {
      findings.push({ id: 'trusted-sender', category: 'sender', severity: 'good', points: -10, target: sender, title: 'Sender is on your trusted list, and the email is verified', detail: `${from.address} passed authentication, so it really comes from ${org}.` });
    } else if (ok === false) {
      findings.push({ id: 'trusted-spoof', category: 'sender', severity: 'high', points: 25, target: sender, title: 'Uses a trusted address, but the email is not verified', detail: `${from.address} is on your trusted list, but this email failed authentication. Someone may be faking that address.`, plain: 'It uses the address of someone you trust, but it wasn’t really sent by them.' });
    } else {
      findings.push({ id: 'trusted-sender', category: 'sender', severity: 'info', points: 0, target: sender, title: 'Sender is on your trusted list', detail: 'Nobody checked this email’s sender (common for mail inside a company, and for pasted emails), so Unmask can’t confirm it really came from them.' });
    }
  }
  return findings;
}

/** What trusting a sender switches off once an email is verified to be theirs: doubts about who they are. */
const IDENTITY_FINDINGS = new Set(['brand-impersonation', 'sender-lookalike', 'freemail-org', 'first-contact', 'history-brand-mismatch', 'contact-impersonation', 'return-path-mismatch']);
/** Wording that is normal from someone you know. Changed bank details, files and bad links still count in full: accounts get hacked. */
const WORDING_FINDINGS = new Set(['urgency', 'credential-request', 'money-lure', 'reply-to-mismatch', 'bec-gift-card', 'bec-payment']);

export function applyTrust(findings: Finding[]): Finding[] {
  return findings
    .filter((f) => !IDENTITY_FINDINGS.has(f.id))
    .map((f) => (WORDING_FINDINGS.has(f.id) && f.points > 4 ? { ...f, severity: 'low' as const, points: 4, detail: `${f.detail ?? ''} Counted lightly because you trust this sender.`.trim() } : f));
}
