/**
 * Domains that nearly match one the reader knows: a supplier who writes every week, or the reader's own
 * company. Needs no set-up: it compares with the sender history and the address the email was sent to.
 */
import type { Finding, ParsedEmail } from '../core/types';
import { getHeaders } from '../core/parse';
import { hostInfo, registrableDomain } from '../lib/domain';
import { brandOwningDomain, FREE_MAIL_DOMAINS } from './brands';
import type { SenderHistory } from './history';
import { skeleton } from './lookalike';

function editDistance(a: string, b: string, max = 2): number {
  if (Math.abs(a.length - b.length) > max) return max + 1;
  let prev = Array.from({ length: b.length + 1 }, (_, i) => i);
  for (let i = 1; i <= a.length; i++) {
    const row = [i];
    for (let j = 1; j <= b.length; j++) row[j] = Math.min(prev[j]! + 1, row[j - 1]! + 1, prev[j - 1]! + (a[i - 1] === b[j - 1] ? 0 : 1));
    prev = row;
  }
  return prev[b.length]!;
}

/** How a domain imitates a known one: nearly the same letters, or the same name with another ending. Null when it doesn't. */
export function nearDomain(domain: string, known: string): 'letters' | 'ending' | null {
  const a = hostInfo(domain), b = hostInfo(known);
  if (!a.label || !b.label || a.domain === b.domain || b.label.length < 5 || a.label === 'example') return null;
  if (a.label === b.label) return 'ending';
  const plain = (s: string) => s.replace(/-/g, '');
  if (plain(a.label) === plain(b.label) || skeleton(a.label) === skeleton(b.label)) return 'letters';
  const short = Math.min(a.label.length, b.label.length);
  // Short names are often one letter apart by chance (acme.com, acne.com).
  return short >= 12 ? (editDistance(a.label, b.label) <= 2 ? 'letters' : null) : short >= 8 && editDistance(a.label, b.label, 1) <= 1 ? 'letters' : null;
}

/** The domain of the mailbox this email arrived in, unless it is a public email service. */
export function ownDomain(email: ParsedEmail): string | null {
  const to = getHeaders(email, 'delivered-to')[0]?.match(/@([^\s>,;]+)/)?.[1] ?? (email.to.length === 1 ? email.to[0]!.domain : '');
  const org = to ? registrableDomain(to.toLowerCase()) : '';
  return org && !FREE_MAIL_DOMAINS.has(org) && !brandOwningDomain(org) ? org : null;
}

export function familiarFindings(email: ParsedEmail, history?: SenderHistory): Finding[] {
  const from = email.from;
  if (!from?.domain) return [];
  const domain = registrableDomain(from.domain);
  if (FREE_MAIL_DOMAINS.has(domain) || brandOwningDomain(domain)) return [];
  const target = { kind: 'sender' } as const;

  const own = ownDomain(email);
  const like = own ? nearDomain(domain, own) : null;
  if (own && like) {
    const letters = like === 'letters';
    return [{
      id: 'own-domain-lookalike', category: 'sender', severity: letters ? 'high' : 'low', points: letters ? 30 : 5, target,
      title: `${domain} is not your organisation’s ${own}`,
      detail: letters ? `The sender’s address is almost the same as yours, but not the same. Fraudsters register names like this to pose as your boss or a colleague.` : `It has the same name with a different ending. If your organisation doesn’t own ${domain}, someone is posing as a colleague.`,
      plain: letters ? 'It pretends to come from your own organisation.' : 'It comes from an address like your organisation’s, but not the same.',
    }];
  }

  if (!history) return [];
  const all = Object.values(history.senders);
  if (all.some((r) => r.domain === domain && r.count >= 3)) return [];
  const seen = new Map<string, number>();
  for (const r of all) if (r.domain !== domain) seen.set(r.domain, (seen.get(r.domain) ?? 0) + r.count);
  for (const [known, n] of [...seen].filter(([, c]) => c >= 3).sort((a, b) => b[1] - a[1])) {
    if (FREE_MAIL_DOMAINS.has(known)) continue;
    const near = nearDomain(domain, known);
    if (!near) continue;
    const letters = near === 'letters';
    return [{
      id: 'known-domain-lookalike', category: 'sender', severity: letters ? 'high' : 'medium', points: letters ? 30 : 12, target,
      title: `${domain} imitates ${known}, which has emailed you ${n} times`,
      detail: letters ? 'The two names differ by a letter or a hyphen. This is how fraudsters take over a conversation with a supplier.' : 'The name is the same but the ending is different. It may be another office of the same company, or someone posing as it. Check before you pay or sign in.',
      plain: `Its address looks like ${known}, which you know, but it isn’t the same.`,
    }];
  }
  return [];
}
