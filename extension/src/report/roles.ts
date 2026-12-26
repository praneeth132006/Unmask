/**
 * What part an address, link or file plays in the scam. An email names plenty of innocent parties: the company being
 * imitated, the person it was sent to, the host of a shared service. Only what belongs to the scammer may be blocked,
 * hunted for or handed to other tools as malicious.
 */
import type { LinkInfo, Report, Severity } from '../core/types';
import { SEVERITY_RANK } from '../core/score';
import { brandOwningDomain, FREE_MAIL_DOMAINS } from '../analyzers/brands';
import { isSharedHost, isWidelyUsed } from '../analyzers/radar';
import { registrableDomain } from '../lib/domain';

/** malicious: the scammer's own. spoofed: a real party whose name was faked. shared: a host many honest people use. seen: in the email, nothing against it. */
export type IocRole = 'malicious' | 'spoofed' | 'shared' | 'seen';
export const ROLE_LABEL: Record<IocRole, string> = { malicious: 'block', spoofed: 'faked: do not block', shared: 'shared host: do not block', seen: 'seen in the email' };

/** Names that appear inside every Office file, PDF or web page as format identifiers. */
const NAMESPACE = /(^|\.)(w3\.org|openxmlformats\.org|schemas\.microsoft\.com|purl\.org|ns\.adobe\.com|iptc\.org|xml\.org|oasis-open\.org|dublincore\.org|schema\.org|npes\.org|aiim\.org)$/;
export const isNamespaceHost = (host: string) => NAMESPACE.test(host.toLowerCase());

const worst = (flags: { severity: Severity }[]) => flags.reduce((n, f) => Math.max(n, SEVERITY_RANK[f.severity]), 0);
const orgOf = (address: string | null | undefined) => registrableDomain((address ?? '').split('@').pop()!.toLowerCase());
const hostOf = (url: string) => { try { return new URL(url).hostname.toLowerCase(); } catch { return ''; } };

export interface Roles {
  recipient(address: string): boolean;
  address(address: string): IocRole;
  host(host: string): IocRole;
  url(url: string): IocRole;
  sender: IocRole;
}

export function rolesFor(report: Report): Roles {
  const { email, auth } = report;
  const bad = report.verdict !== 'clear' && !report.notChecked;
  const mine = new Set(email.to.map((m) => m.address.toLowerCase()));
  const own = new Set(email.to.map((m) => registrableDomain(m.domain)).filter((d) => d && !FREE_MAIL_DOMAINS.has(d)));
  const from = email.from?.address.toLowerCase() ?? '';
  const fromOrg = orgOf(from);
  const ids = new Set(report.findings.filter((f) => f.points > 0).map((f) => f.id));
  const lookalike = ids.has('sender-lookalike') || ids.has('protected-lookalike') || ids.has('own-domain-lookalike') || ids.has('known-domain-lookalike');
  const takeover = ids.has('payee-changed') || ids.has('fingerprint-changed');

  const sender: IocRole = !bad || !from ? 'seen'
    : lookalike ? 'malicious'
    : own.has(fromOrg) || brandOwningDomain(fromOrg) || auth.dmarc === 'fail' ? 'spoofed'
    // A real mailbox the scammer opened at Gmail or Outlook: the exact address is theirs, the domain isn't.
    : takeover ? 'seen'
    : auth.dmarc === 'pass' || FREE_MAIL_DOMAINS.has(fromOrg) ? 'malicious' : 'seen';

  const flagged = new Map<string, number>();
  const byUrl = new Map<string, number>();
  for (const l of report.links as LinkInfo[]) {
    const w = worst(l.flags);
    if (l.host) flagged.set(l.host.toLowerCase(), Math.max(flagged.get(l.host.toLowerCase()) ?? 0, w));
    byUrl.set(l.resolved, Math.max(byUrl.get(l.resolved) ?? 0, w));
  }
  const landed = new Map((report.traced ?? []).flatMap((t) => t.urls.map((u) => [u, byUrl.get(t.from) ?? 0] as const)));

  const host = (h: string): IocRole => {
    const x = h.toLowerCase();
    const org = registrableDomain(x);
    if (isNamespaceHost(x) || own.has(org)) return 'seen';
    if (brandOwningDomain(org)) return 'seen';
    if (isSharedHost(x)) return x === org ? 'shared' : (flagged.get(x) ?? 0) >= SEVERITY_RANK.medium && bad ? 'malicious' : 'shared';
    if (isWidelyUsed(org)) return 'shared';
    if (bad && (flagged.get(x) ?? 0) >= SEVERITY_RANK.medium) return 'malicious';
    if (sender === 'malicious' && org === fromOrg && !FREE_MAIL_DOMAINS.has(org)) return 'malicious';
    return 'seen';
  };
  return {
    sender,
    recipient: (a) => mine.has(a.toLowerCase()),
    host,
    address(a) {
      const x = a.toLowerCase();
      if (x === from) return sender;
      const org = orgOf(x);
      if (!bad || own.has(org) || brandOwningDomain(org)) return 'seen';
      if (sender === 'malicious' && org === fromOrg) return 'malicious';
      // A Reply-To that takes the answer somewhere else is where the scammer reads it.
      return email.replyTo.some((r) => r.address.toLowerCase() === x) && ids.has('reply-to-mismatch') ? 'malicious' : 'seen';
    },
    url(u) {
      const h = hostOf(u);
      const org = registrableDomain(h);
      if (!bad || isNamespaceHost(h) || own.has(org) || brandOwningDomain(org)) return 'seen';
      if (landed.has(u)) return 'malicious';
      return (byUrl.get(u) ?? 0) >= SEVERITY_RANK.medium ? 'malicious' : host(h) === 'malicious' ? 'malicious' : 'seen';
    },
  };
}
