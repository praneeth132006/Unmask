import { getHeaders } from '../core/parse';
import type { Finding, ParsedEmail } from '../core/types';
import { brandsMentionedIn, disguisedBrand, FREE_MAIL_DOMAINS, isBrandDomain, isCountrySite, senderClaim } from './brands';
import { detectLookalike } from './lookalike';
import { registrableDomain, sameOrg } from '../lib/domain';

const ORG_WORDS = /\b(support|security|billing|account|accounts|service|services|team|admin|administrator|helpdesk|help desk|it department|payroll|hr|bank|verification|compliance|notification|alert|customer care)\b/i;
const EMAIL_IN_TEXT = /[\w.+-]+@[\w-]+(\.[\w-]+)+/;

/** `verified` means DMARC passed: the email really comes from the domain it shows. */
export function analyzeSender(email: ParsedEmail, verified = false): Finding[] {
  const findings: Finding[] = [];
  const from = email.from;
  // One person sends an email; two addresses in From make apps disagree about which one to show.
  const line = email.headers.find((h) => h.key === 'from')?.value ?? '';
  const others = [...new Set([...line.replace(/"[^"]*"/g, '').matchAll(/[\w.+'-]+@([\w-]+(?:\.[\w-]+)+)/g)].filter((m) => !line.includes('<') || line.includes(`<${m[0]}>`)).map((m) => registrableDomain(m[1]!.toLowerCase())))];
  if (others.length > 1) findings.push({ id: 'from-several', category: 'sender', severity: 'medium', points: 12, title: 'The From line names more than one sender', target: { kind: 'sender' }, detail: `It lists addresses at ${others.slice(0, 3).join(' and ')}. Mail apps show only one of them, so this can hide who really wrote.`, plain: 'It names two different senders at once, which real mail almost never does.' });
  if (!from) {
    findings.push({ id: 'from-missing', category: 'sender', severity: 'medium', points: 10, title: 'The email has no valid From address' });
    return findings;
  }
  const fromOrg = registrableDomain(from.domain);

  // 1. Display name that contains a *different* email address: "PayPal <service@paypal.com>" <evil@x.xyz>
  const nameEmail = from.name.match(EMAIL_IN_TEXT)?.[0];
  if (nameEmail && nameEmail.toLowerCase() !== from.address.toLowerCase()) {
    findings.push({
      id: 'display-name-email',
      category: 'sender',
      severity: 'high',
      points: 25,
      title: 'Display name shows a different email address',
      detail: `The name says "${nameEmail}", but the email was really sent from ${from.address}.`,
    });
  }

  // 2. Lookalike sender domain (paypa1.com, pаypal.com with Cyrillic а, ...)
  const look = detectLookalike(from.domain);
  if (look) {
    const strong = look.kind === 'homoglyph' || look.kind === 'typo';
    findings.push({
      id: 'sender-lookalike',
      category: 'sender',
      severity: strong ? 'critical' : 'high',
      points: strong ? 35 : 20,
      title: `Sender domain imitates ${look.brand.name}`,
      detail: `${from.domain} ${look.explanation}.`,
    });
  }

  // 3. Display name claims a brand, but the domain isn't that brand's.
  const claimed = brandsMentionedIn(senderClaim(from.name, from.domain)).filter((b) => !isBrandDomain(b, fromOrg) && !(verified && (isCountrySite(b, fromOrg) || (b.name === 'Google' && fromOrg === 'googlegroups.com' && /google groups/i.test(from.name)))));
  const explainedByLookalike = look !== null && claimed.some((b) => b.name === look.brand.name);
  if (claimed.length && !explainedByLookalike) {
    findings.push({
      id: 'brand-impersonation',
      category: 'sender',
      severity: 'high',
      points: 25,
      title: `Claims to be ${claimed.map((b) => b.name).join(' / ')}, but isn't sent from their domain`,
      detail: `Sent from ${from.domain}. ${claimed[0]!.name} sends from ${claimed[0]!.domains.slice(0, 3).join(', ')}.`,
    });
  } else if (claimed.length) {
    // Already explained by the lookalike finding; still note the brand claim at low weight.
    findings.push({ id: 'brand-impersonation', category: 'sender', severity: 'medium', points: 10, title: `Display name uses the ${claimed[0]!.name} brand` });
  }

  const disguised = claimed.length ? null : disguisedBrand(from.name);
  if (disguised && !isBrandDomain(disguised, fromOrg)) {
    findings.push({
      id: 'brand-impersonation',
      category: 'sender',
      severity: 'critical',
      points: 35,
      title: `The sender's name imitates ${disguised.name} with look-alike letters`,
      detail: `"${from.name}" is spelt to look like ${disguised.name}. It was sent from ${from.domain}.`,
    });
  }

  // Anyone can open a project on an app host in minutes and send its automatic emails under any name.
  if (/(?:^|\.)(?:firebaseapp\.com|web\.app)$/.test(from.domain) && from.name) {
    findings.push({
      id: 'sender-app-host',
      category: 'sender',
      severity: 'medium',
      points: 15,
      title: 'Sent from a throwaway app address, not a company’s own domain',
      detail: `${from.domain} is a free address Google gives to test apps. Real companies send from a domain of their own.`,
    });
  }

  // 4. Free webmail pretending to be an organisation.
  if (FREE_MAIL_DOMAINS.has(fromOrg) && (claimed.length || ORG_WORDS.test(from.name))) {
    findings.push({
      id: 'freemail-org',
      category: 'sender',
      severity: 'medium',
      points: 15,
      title: `"${from.name}" is writing from a free ${fromOrg} account`,
      detail: 'Real companies and IT departments do not send official notices from personal webmail.',
    });
  }

  // 5. Replies go somewhere else.
  const reply = email.replyTo.find((r) => r.domain && !sameOrg(r.domain, from.domain));
  // Mailing lists send replies to the list: the Reply-To is the List-Post address.
  const listPost = getHeaders(email, 'list-post')[0]?.match(/mailto:([^>\s]+)/i)?.[1]?.toLowerCase();
  const listId = getHeaders(email, 'list-id')[0] ?? '';
  // Only Google can send DMARC-verified mail from googlegroups.com, and there a reply to the author is normal.
  const googleGroup = verified && fromOrg === 'googlegroups.com';
  // Anyone can add list headers, so a list never excuses replies to free webmail.
  const toList = googleGroup || (!!reply && !FREE_MAIL_DOMAINS.has(registrableDomain(reply.domain)) && ((listPost !== undefined && listPost === reply.address.toLowerCase()) || (listId !== '' && sameOrg(reply.domain, listId.match(/<([^>]+)>/)?.[1]?.split('.').slice(1).join('.') || listId))));
  if (reply && toList) {
    findings.push({ id: 'reply-to-mismatch', category: 'sender', severity: 'info', points: 0, title: 'Replies go to the mailing list', target: { kind: 'header', key: 'reply-to' }, detail: `This came through a mailing list, so Reply goes to ${reply.address}, the list itself.` });
  } else if (reply) {
    const freemail = FREE_MAIL_DOMAINS.has(registrableDomain(reply.domain));
    findings.push({
      id: 'reply-to-mismatch',
      category: 'sender',
      severity: freemail ? 'high' : 'medium',
      points: freemail ? 20 : 12,
      title: 'Replies go to a different address',
      target: { kind: 'header', key: 'reply-to' },
      detail: `If you hit Reply, your answer goes to ${reply.address} instead of ${from.address}.`,
    });
  }

  // 6. Bounce address on an unrelated domain — common for mailing services, so low weight.
  const rpDomain = email.returnPath?.split('@')[1];
  if (rpDomain && !sameOrg(rpDomain, from.domain)) {
    findings.push({
      id: 'return-path-mismatch',
      category: 'sender',
      severity: 'low',
      points: 3,
      title: 'Bounce address is on a different domain',
      target: { kind: 'header', key: 'return-path' },
      detail: `Return-Path is ${email.returnPath}. Normal for newsletters sent through mailing services.`,
    });
  }

  // Everything else is about the From line.
  return findings.map((f) => ({ target: { kind: 'sender' } as const, ...f }));
}
