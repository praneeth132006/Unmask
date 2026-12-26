/**
 * "Explain it like I'm five": one short, friendly verdict for people who
 * don't want SPF, DKIM or redirect chains. Built only from the findings the
 * analyzers already produced, so it never says more than the evidence.
 */
import type { Finding, Report } from './types';
import { brandsMentionedIn, senderClaim } from '../analyzers/brands';
import { detectLookalike } from '../analyzers/lookalike';

export interface PlainSummary {
  /** One sentence: what this email is. */
  headline: string;
  /** Up to three reasons, each a short everyday sentence. */
  reasons: string[];
  /** What to do now. */
  action: string;
}

export function claimedBrand(report: Report): string | null {
  const from = report.email.from;
  if (!from) return null;
  return brandsMentionedIn(senderClaim(from.name, from.domain))[0]?.name ?? detectLookalike(from.domain)?.brand.name ?? null;
}

/** An everyday sentence for a finding, or null if it isn't worth saying to a non-expert. */
export function plainReason(f: Finding, report: Report): string | null {
  const brand = claimedBrand(report);
  const id = f.id;
  if (id === 'protected-contact') return f.plain ?? 'It pretends to be someone you know, but it isn’t from their real address.';
  if (id === 'protected-brand' || id === 'protected-lookalike') return f.plain ?? 'It pretends to be a company you use, but that company didn’t send it.';
  if (id === 'protected-link-lookalike') return 'A link leads to a fake copy of a website you use.';
  if (id === 'trusted-spoof') return 'It uses the address of someone you trust, but it wasn’t really sent by them.';
  if (id === 'contact-impersonation') return 'It uses the name of someone you know, from an address they don’t use.';
  if (id === 'sender-lookalike' || id === 'brand-impersonation' || id === 'history-brand-mismatch' || id.startsWith('fake-logo-')) {
    return brand ? `It pretends to be ${brand}, but ${brand} didn’t send it.` : 'The sender is pretending to be someone else.';
  }
  if (id === 'display-name-email') return 'The sender’s name hides a different email address.';
  if (id === 'freemail-org') return 'It claims to be a company but comes from a free personal email account.';
  if (id === 'reply-to-mismatch') {
    const to = report.email.replyTo.find((r) => r.address)?.address;
    return to ? `If you reply, your answer goes to ${to}, not to the address it came from.` : 'If you reply, your answer goes to a different address than the one it came from.';
  }
  if (id === 'dmarc-fail') return 'Its sender address could not be confirmed as real.';
  if (id === 'auth-results-forged') return 'It carries a fake “security checked” stamp to look safe.';
  if (id === 'multiple-from' || id === 'webmail-forged') return 'The sender’s address is faked.';
  if (id.startsWith('dkim-added-') || id === 'dkim-body-altered' || id === 'dkim-partial-body') return 'Parts of it were changed after the real sender wrote it.';
  if (id === 'dkim-old-signature' || id === 'replay-addressee') return 'It looks like an old genuine email that someone re-sent to you.';
  if (id === 'fake-reply') return 'It pretends to be a reply to a conversation you never had.';
  if (id === 'received-workstation' || id === 'mailer-spam-tool') return 'It was sent with tools that scammers use, not by a real company’s mail system.';
  if (id === 'link-lookalike' || id === 'link-brand-in-domain') return 'A link leads to a fake website made to look like a real one.';
  if (id === 'link-text-mismatch') return 'A link says one website but really goes to another.';
  if (id === 'link-dangerous-scheme' || id === 'link-userinfo' || id === 'link-ip-host') return 'A link is built to trick you about where it goes.';
  if (id === 'link-shortener') return 'A link hides where it really goes.';
  if (id === 'qr-code') return 'It asks you to scan a QR code, which hides where it leads.';
  if (id === 'html-form') return 'It asks you to type a password or details right inside the email.';
  if (id === 'credential-request') return 'It asks you to log in or confirm your account details.';
  if (id === 'urgency') return report.verdict === 'clear' ? 'It gives you a deadline.' : 'It tries to rush or scare you into acting fast.';
  if (id === 'bec-bank-change') return 'It says bank details have changed, a common way to steal payments.';
  if (id === 'bec-gift-card') return 'It asks you to buy gift cards for someone. That is a common scam.';
  if (id === 'bec-payment' || id === 'bec-pattern') return 'It asks you to send money.';
  if (id.startsWith('attachment-') && (f.severity === 'high' || f.severity === 'critical')) return 'It has an attached file that could harm your computer.';
  if (id.startsWith('cert-') || id.startsWith('age-')) return f.severity === 'high' || f.severity === 'medium' ? 'It comes from, or links to, a website that was set up only days ago.' : null;
  if (id === 'first-contact' && f.points > 0) return 'You have never received an email from this sender before.';
  if (id.startsWith('vt-') && f.points > 0) return 'Antivirus companies have flagged something in it as dangerous.';
  // Newer checks (ClickFix, fake jobs, calendar lures, rules…) carry their own everyday sentence.
  if (f.plain && (f.severity === 'medium' || f.severity === 'high' || f.severity === 'critical')) return f.plain;
  return null;
}

/** Findings that describe the same problem; only the most serious one is said. */
const SAME_PROBLEM: Record<string, string> = {
  'protected-link-lookalike': 'fake-site',
  'link-lookalike': 'fake-site',
  'link-brand-in-domain': 'fake-site',
  'protected-contact': 'impostor-person',
  'contact-impersonation': 'impostor-person',
  'bec-payment': 'money',
  'bec-pattern': 'money',
  'credential-request': 'login',
  'html-form': 'login',
};

export function plainSummary(report: Report): PlainSummary {
  const reasons: string[] = [];
  const said = new Set<string>();
  for (const f of report.findings) {
    if (f.points <= 0) continue;
    const r = plainReason(f, report);
    const group = SAME_PROBLEM[f.id] ?? r;
    if (!r || !group || said.has(group) || reasons.includes(r)) continue;
    said.add(group);
    reasons.push(r);
    if (reasons.length >= 3) break;
  }
  const trusted = report.findings.some((f) => f.id === 'trusted-sender');
  const known = report.findings.some((f) => f.id === 'known-sender');
  const noun = nounFor(report);
  const say = (p: PlainSummary): PlainSummary => (noun === 'email' ? p : { headline: reword(p.headline, noun), reasons: p.reasons.map((r) => reword(r, noun)), action: reword(p.action, noun) });

  if (report.verdict === 'high') {
    return say({
      headline: 'This email looks like a scam.',
      reasons: reasons.length ? reasons : ['Several things about it are typical of scam emails.'],
      action: actionFor(report),
    });
  }
  if (report.verdict === 'suspicious') {
    return say({
      headline: 'Be careful with this email.',
      reasons: reasons.length ? reasons : ['Some things about it are unusual.'],
      action: actionFor(report),
    });
  }
  if (report.notChecked) {
    return say({
      headline: 'Unmask couldn’t check this email.',
      reasons: [report.notChecked],
      action: 'Not checked doesn’t mean safe. Don’t click, pay or reply until you have confirmed it with the sender another way.',
    });
  }
  // With no proof of the sender, "nothing looks wrong" would promise too much.
  const unproven = noun === 'email' && report.auth.dmarc !== 'pass' && !trusted;
  return say({
    headline: trusted ? 'This email is from a sender on your trusted list.' : reasons.length ? 'Nothing serious found. Worth knowing:' : unproven || noun !== 'email' || report.unchecked?.length ? 'No red flags in what Unmask could check.' : 'Nothing looks wrong with this email.',
    reasons: reasons.length ? reasons : known ? ['You often get email from this sender.'] : [],
    action: 'That isn’t a guarantee. If it asks for money or a password out of the blue, double-check first.',
  });
}

/** What was checked: an email, a pasted text message or a single link. */
export function nounFor(report: Report): 'email' | 'message' | 'link' {
  return report.kind ?? 'email';
}

/** The same sentence about a text message or link instead of an email. */
export function reword(text: string, noun: 'email' | 'message' | 'link'): string {
  if (noun === 'email') return text;
  return text.replace(/\bemails?\b/gi, (w) => {
    const out = w.endsWith('s') ? `${noun}s` : noun;
    return w[0] === 'E' ? out[0]!.toUpperCase() + out.slice(1) : out;
  }).replace(/\ban (message|link)/g, 'a $1');
}

/**
 * What to do now, for the kind of trick this is. "Don't click its links" is no
 * help when the danger is a phone number or a changed bank account.
 */
export function actionFor(report: Report): string {
  const ids = report.findings.filter((f) => f.points > 0).map((f) => f.id);
  const has = (re: RegExp) => ids.some((id) => re.test(id));
  const high = report.verdict === 'high';
  const end = high ? ' Then delete it or report it.' : '';
  if (nounFor(report) === 'link') return high ? 'Don’t open it. If you need that website, type its address yourself.' : 'Don’t open it unless you expected it. If you need that website, type its address yourself.';
  if (has(/^(?:payee-changed|bec-bank-change)$/)) return `Don’t pay the new account yet. Call them on a number you already had, not one from this email, and ask if the change is real.`;
  if (has(/^bec-gift-card$/)) return `Don’t buy gift cards and don’t send any codes. Ask the person it claims to be, by phone or face to face.${end}`;
  if (has(/^(?:callback-phishing|calendar-callback|rule-tech-support.*)$/)) return `Don’t call the number in it, and never let a caller onto your computer. If you’re worried about a charge, check your account in the company’s own app or website.${end}`;
  if (has(/^platform-abuse$/)) return `Don’t call the number or follow the note in it. Sign in on the company’s own website to see whether the request is there.${end}`;
  if (has(/^clickfix/)) return `Don’t copy or run anything it tells you to. No real check asks you to paste a command.${end}`;
  if (has(/^(?:device-code-lure|oauth-consent-link)$/)) return `Don’t enter the code or approve the request. It would let someone else into your account.${end}`;
  if (has(/^rule-code-request/)) return `Don’t send the code to anyone. Whoever has it can get into your account.${end}`;
  if (ids.includes('risky-file-name') || report.attachments.some((a) => a.flags.some((f) => f.severity === 'high' || f.severity === 'critical'))) return `Don’t open the attached file. Don’t click its links or reply.${high ? end : ' Ask the sender about it another way first.'}`;
  if (has(/^job-scam$/)) return `Don’t pay anything or send your ID or bank details. Look the job up on the company’s own website.${end}`;
  if (has(/^(?:bec-|payee-|money-lure$|rule-(?:safe-account|family-new-number|cheque-overpayment|digital-arrest|debt-threat|rental-deposit|advance-fee|pay-to-receive|prize|guaranteed-return|order-on-credit|domain-renewal|scholarship))/)) return `Don’t send money, bank details or gift cards. Check first with someone you trust, or call the real person or company on a number you already had.${end}`;
  if (has(/^(?:credential-request|html-form|account-threat|link-lookalike|link-brand-in-domain|protected-link-lookalike|parcel-fee-lure|qr-code|calendar-lure)$/)) return `Don’t use its links${ids.includes('qr-code') ? ' or QR code' : ''}. If you want to check your account, type the company’s address yourself or open its app.${end}`;
  if (high) return 'Don’t click its links, don’t open its files and don’t reply. You can delete it or report it.';
  return 'Before you click anything or send money, check with the sender another way, such as a phone call or their official app.';
}
