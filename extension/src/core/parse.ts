import PostalMime from 'postal-mime';
import type { Address } from 'postal-mime';
import type { Mailbox, ParsedAttachment, ParsedEmail } from './types';

function toMailbox(addr: Address | undefined | null): Mailbox | null {
  if (!addr) return null;
  // Groups ("Team: a@x, b@y;") — use the first member.
  const box = addr.group ? addr.group[0] : addr;
  if (!box?.address) return null;
  const address = box.address.trim();
  const at = address.lastIndexOf('@');
  return {
    name: (box.name ?? '').trim(),
    address,
    domain: at >= 0 ? address.slice(at + 1).toLowerCase().replace(/\.$/, '') : '',
  };
}

function toMailboxes(list: Address[] | undefined): Mailbox[] {
  return (list ?? []).flatMap((a) => (a.group ? a.group : [a])).map(toMailbox).filter((m): m is Mailbox => m !== null);
}

function toBytes(content: ArrayBuffer | Uint8Array | string): Uint8Array {
  if (typeof content === 'string') return new TextEncoder().encode(content);
  return content instanceof Uint8Array ? content : new Uint8Array(content);
}

/**
 * An email's bytes as text that can cross between extension parts. Mail in an older character set isn't valid UTF-8;
 * reading it as if it were loses its letters for good. Those emails keep every byte: each one above 127 becomes the
 * private character U+F700 + byte ("x-user-defined"), which `mailBytes` turns back.
 */
export function mailText(bytes: ArrayBuffer | Uint8Array): string {
  try {
    return new TextDecoder('utf-8', { fatal: true }).decode(bytes);
  } catch {
    return new TextDecoder('x-user-defined').decode(bytes);
  }
}

/** The email's own bytes, whichever way `mailText` wrote them. */
export function mailBytes(raw: string | ArrayBuffer | Uint8Array): Uint8Array {
  if (typeof raw !== 'string') return toBytes(raw);
  if (!/[\uf780-\uf7ff]/.test(raw) || /[\u0080-\uf77f\uf800-\uffff]/.test(raw)) return new TextEncoder().encode(raw);
  return Uint8Array.from(raw, (c) => c.charCodeAt(0) & 0xff);
}

/**
 * Files saved by other programs: UTF-16 text, a byte-order mark, blank lines before the headers, or old Mac line
 * ends. Each would hide the headers. Anything normal is returned untouched, so signatures still match byte for byte.
 */
export function normalizeRaw(raw: string | ArrayBuffer | Uint8Array): string | ArrayBuffer | Uint8Array {
  if (typeof raw === 'string' && /[\uf780-\uf7ff]/.test(raw)) raw = mailBytes(raw);
  if (typeof raw === 'string') {
    let s = raw.charCodeAt(0) === 0xfeff ? raw.slice(1) : raw;
    if (/^\s*[\r\n]/.test(s.slice(0, 200))) s = s.replace(/^\s+/, '');
    return s.includes('\r') && !s.includes('\n') ? s.replace(/\r/g, '\r\n') : s;
  }
  let b = toBytes(raw);
  const utf16 = b[0] === 0xff && b[1] === 0xfe ? 'utf-16le' : b[0] === 0xfe && b[1] === 0xff ? 'utf-16be' : null;
  if (utf16) return normalizeRaw(new TextDecoder(utf16).decode(b));
  if (b[0] === 0xef && b[1] === 0xbb && b[2] === 0xbf) b = b.subarray(3);
  let i = 0;
  while (i < b.length && (b[i] === 10 || b[i] === 13 || b[i] === 32 || b[i] === 9)) i++;
  if (i && b.subarray(0, i).some((c) => c === 10 || c === 13)) b = b.subarray(i);
  if (b.includes(13) && !b.includes(10)) return new Uint8Array(Array.from(b).flatMap((c) => (c === 13 ? [13, 10] : [c])));
  return b.length === (raw as ArrayBuffer).byteLength ? raw : b;
}

/** Gmail's "Show original" page and copy/paste often lose the CR in CRLF; postal-mime handles both. */
export async function parseEmail(raw: string | ArrayBuffer | Uint8Array): Promise<ParsedEmail> {
  const email = await PostalMime.parse(raw, { attachmentEncoding: 'arraybuffer', forceRfc822Attachments: true });

  const attachments: ParsedAttachment[] = email.attachments.map((a, i) => {
    const content = toBytes(a.content);
    return {
      filename: a.filename ?? (/message\/rfc822/i.test(a.mimeType) ? 'attached email.eml' : /text\/calendar/i.test(a.mimeType) ? 'invite.ics' : `attachment-${i + 1}`),
      mimeType: a.mimeType,
      size: content.byteLength,
      disposition: a.disposition,
      contentId: a.contentId,
      related: Boolean(a.related),
      content,
    };
  });

  const returnPath = email.returnPath?.replace(/^<|>$/g, '').trim() || null;

  return {
    headers: email.headers.map((h) => ({ key: h.key, name: h.originalKey ?? h.key, value: h.value })),
    from: toMailbox(email.from),
    sender: toMailbox(email.sender),
    replyTo: toMailboxes(email.replyTo),
    returnPath,
    to: toMailboxes(email.to),
    subject: email.subject ?? '',
    date: email.date ?? null,
    messageId: email.messageId ?? null,
    html: email.html ?? null,
    text: email.text ?? null,
    attachments,
  };
}

const MAIL_HEADERS = new Set(['from', 'to', 'subject', 'date', 'received', 'message-id', 'return-path', 'delivered-to', 'reply-to', 'mime-version', 'cc', 'sender']);

/**
 * Why this input can't be judged as an email, in plain words, or null when it can.
 * "Nothing looks wrong" about an empty file or a photo would be a false all-clear.
 */
export function unreadableReason(raw: string | ArrayBuffer | Uint8Array, email: ParsedEmail | null): string | null {
  const head = typeof raw === 'string' ? Uint8Array.from(raw.slice(0, 8), (c) => c.charCodeAt(0) & 0xff) : toBytes(raw).subarray(0, 8);
  const size = typeof raw === 'string' ? raw.trim().length : toBytes(raw).length;
  if (!size) return 'The file is empty.';
  if (head[0] === 0xd0 && head[1] === 0xcf && head[2] === 0x11 && head[3] === 0xe0) return 'This is an Outlook .msg file, which Unmask can’t read yet. In Outlook, save the email as .eml, or copy its message source and paste it here.';
  if (!email) return 'This email is built in a way Unmask couldn’t read. Normal emails aren’t.';
  if (!email.headers.some((h) => MAIL_HEADERS.has(h.key))) return 'This doesn’t look like an email: it has no sender, subject or date lines.';
  const hasBody = Boolean(email.text?.trim() || email.html?.trim());
  if (!hasBody && email.attachments.some((a) => isSealed(a))) return 'This email is encrypted, so Unmask can’t see what it says.';
  return null;
}

/** S/MIME or PGP data: the message is inside, but only the recipient's key opens it. */
function isSealed(a: ParsedAttachment): boolean {
  return /pkcs7-mime|pgp-encrypted/i.test(a.mimeType) || /\.(p7m|pgp|gpg)$/i.test(a.filename);
}

/** Parts of the email that nothing looked inside, for "What Unmask couldn't check". */
export function unreadParts(email: ParsedEmail): string[] {
  const out: string[] = [];
  for (const a of email.attachments) {
    if (isSealed(a)) out.push(`${a.filename} is encrypted, so its contents weren’t checked.`);
    else if (/ms-tnef/i.test(a.mimeType) || /^winmail\.dat$/i.test(a.filename)) out.push(`${a.filename} is an Outlook package. The files inside it weren’t checked.`);
    else if (/\.msg$/i.test(a.filename) || /ms-outlook/i.test(a.mimeType)) out.push(`${a.filename} is an email saved by Outlook. Unmask can’t open .msg files, so it wasn’t checked.`);
  }
  return out;
}

export function isAttachedEmail(a: ParsedAttachment): boolean {
  return /message\/rfc822/i.test(a.mimeType) || /\.eml$/i.test(a.filename);
}

export function getHeaders(email: ParsedEmail, key: string): string[] {
  const k = key.toLowerCase();
  return email.headers.filter((h) => h.key === k).map((h) => h.value);
}
