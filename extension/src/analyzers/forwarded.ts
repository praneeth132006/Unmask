/**
 * "Is this real?" plus a forwarded email: the message that matters is the one inside, and the person who
 * forwarded it is the victim, not the sender. Mail apps write the original sender into the text; nothing
 * proves it, but it says who the scam pretended to be.
 */
import type { Finding, ParsedEmail } from '../core/types';
import { readable } from './phrasing';
import { analyzeSender } from './sender';

export interface Forwarded { name: string; address: string; subject: string }

const MARK = /(?:-{4,} ?(?:forwarded|original|weitergeleitete|mensaje|messaggio|message|doorgestuurd|mensagem)[^-]{0,30}-{4,}|begin forwarded message:|anfang der weitergeleiteten nachricht:|début du message (?:réexpédié|transféré) ?:|inicio del mensaje reenviado:)/i;
const PREFIX = /^\s*(?:fwd?|wg|tr|rv|enc|doorst|vs|vb|pd)\s*:/i;
const FROM = /(?:^|[\s*>])(?:from|von|de|da|van|från|fra|od|от) ?: ?\*?\s*([^<>\n]{0,120}?)\s*(?:<|\[mailto:|&lt;)?\s*([\w.+'-]+@[\w-]+(?:\.[\w-]+)+)/i;
const SUBJECT = /(?:subject|betreff|objet|asunto|assunto|oggetto|onderwerp|ämne|emne|temat|тема) ?: ?\*?\s*(.{1,150}?)(?=\s+(?:to|cc|date|sent|an|à|para|a|aan|till|datum|fecha|data) ?:|$|\n)/i;

export function readForwarded(email: ParsedEmail, visibleText: string): Forwarded | null {
  const text = readable(visibleText);
  const mark = text.match(MARK);
  if (!mark && !PREFIX.test(email.subject)) return null;
  const part = text.slice(mark ? mark.index! : 0).slice(0, mark ? 1500 : 4000);
  const from = part.match(FROM);
  if (!from) return null;
  const head = part.slice(from.index!, from.index! + 700);
  const subject = head.match(SUBJECT);
  if (!subject) return null;
  return { name: from[1]!.replace(/^["'* ]+|["'* ]+$/g, ''), address: from[2]!.toLowerCase(), subject: subject[1]!.trim() };
}

const ABOUT_SENDER = new Set(['display-name-email', 'sender-lookalike', 'brand-impersonation', 'sender-app-host', 'freemail-org']);

/** The name and address checks, run on the sender written inside the forward. */
export function forwardedFindings(email: ParsedEmail, f: Forwarded | null): Finding[] {
  if (!f) return [];
  const domain = f.address.split('@')[1]!;
  const inside: ParsedEmail = { ...email, subject: f.subject, from: { ...email.from!, name: f.name, address: f.address, domain }, replyTo: [] };
  const found = analyzeSender(inside).filter((x) => ABOUT_SENDER.has(x.id)).map((x) => ({ ...x, id: `forwarded-${x.id}`, title: `In the forwarded email: ${x.title}`, target: { kind: 'text' as const, phrases: [f.address] } }));
  return [
    ...found,
    { id: 'forwarded', category: 'sender', severity: 'info', points: 0, title: `Forwarded: the original says it is from ${f.address}`, detail: `The sender checks above are about ${email.from?.address ?? 'the person who forwarded it'}, who passed this on. The original sender, ${f.name ? `“${f.name}” ` : ''}${f.address}, is only what the text says; a forward loses the proof. To check it fully, open the original email, or have it forwarded as an attachment.`, target: { kind: 'text', phrases: [f.address] } },
  ];
}
