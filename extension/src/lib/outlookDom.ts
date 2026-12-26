/**
 * Outlook on the web (outlook.live.com, outlook.office.com, …). Outlook does
 * not expose a message's original source to the page, so Unmask rebuilds the
 * email from what Outlook displays: sender, subject and the rendered body.
 * That covers links, text, images, QR codes, logos and sender checks; header
 * checks (SPF/DKIM/DMARC, delivery path) need "View message source" pasted
 * into the panel. Outlook's markup changes often, so everything here is a
 * best effort with several fallbacks, and found messages are tagged with our
 * own attribute so later lookups don't depend on Outlook's.
 */
import type { GmailMessageRef, GmailState } from './messages';
import type { MailSite } from './gmailProtect';

export const OWA_KEY_ATTR = 'data-unmask-owa';
/** Outlook wraps every rendered email in <div class="rps_XXXX">; the aria label is the English fallback. */
export const OWA_BODY = '[class^="rps_"], [class*=" rps_"], [aria-label="Message body" i], [id^="UniqueMessageBody"], [role="main"] [role="document"]';
export const OUTLOOK_HOSTS = ['outlook.live.com', 'outlook.office.com', 'outlook.office365.com', 'outlook.cloud.microsoft'];

const EMAIL = /[\w.+'-]+@[\w-]+(?:\.[\w-]+)+/;

export function isOutlookUrl(url: string | undefined): boolean {
  try {
    return url ? OUTLOOK_HOSTS.includes(new URL(url).hostname) : false;
  } catch {
    return false;
  }
}

function hash(s: string): string {
  let h = 2166136261;
  for (let i = 0; i < s.length; i++) h = Math.imul(h ^ s.charCodeAt(i), 16777619);
  return (h >>> 0).toString(36);
}

/** "To:", "Cc:" and "Bcc:" lines, in the languages Outlook is used in most: their addresses are not the sender's. */
const RECIPIENT = /^\s*(?:to|cc|bcc|para|a|à|an|naar|aan|do|til|till|kepada|kime|кому|копия|宛先|收件人|抄送|받는 사람|प्रति|إلى)\s*[:：]/i;

function isRecipient(el: Element, root: Element): boolean {
  for (let e: Element | null = el; e && e !== root; e = e.parentElement) {
    if (RECIPIENT.test(e.getAttribute('aria-label') ?? '') || RECIPIENT.test((e.textContent ?? '').slice(0, 24))) return true;
  }
  return false;
}

/** The sender shown in a message header: an element whose title, label or text holds an address. */
function senderIn(root: Element, body: Element): { name: string; address: string } | null {
  for (const el of Array.from(root.querySelectorAll('[title], [aria-label], span, button')).slice(0, 400)) {
    if (body.contains(el) || el.contains(body)) continue;
    const parts = [el.getAttribute('title') ?? '', el.getAttribute('aria-label') ?? '', el.children.length === 0 ? (el.textContent ?? '') : ''];
    for (const p of parts) {
      if (!EMAIL.test(p) || isRecipient(el, root)) continue;
      // The address is what stands in the last <…>. A sender can put another one in their name: "ceo@bank.com <x@evil.top>".
      const angle = [...p.matchAll(/<\s*([^<>\s]+@[^<>\s]+)\s*>/g)].pop()?.[1];
      const address = (angle && EMAIL.exec(angle)?.[0]) || [...p.matchAll(new RegExp(EMAIL, 'g'))].pop()![0];
      // "Name <addr>", "From: Name, addr" or just the address.
      const at = p.lastIndexOf(address);
      const name = (p.slice(0, at) + p.slice(at + address.length)).replace(/^(from|sender)\s*:\s*/i, '').replace(/[<>(),;]/g, ' ').replace(/\s+/g, ' ').trim();
      return { name: name || (el.textContent ?? '').replace(address, '').replace(/[<>]/g, '').trim(), address };
    }
  }
  return null;
}

/** Climbs from the body to the smallest container that also shows the sender, never past the reading pane. */
function containerOf(body: Element): { root: Element; sender: { name: string; address: string } | null } {
  let el: Element | null = body.parentElement;
  for (let i = 0; el && i < 14; i++, el = el.parentElement) {
    // Beyond this lie the message list and other emails: an address found there belongs to someone else.
    if (el.matches('body, html') || el.querySelector('[role="listbox"] [role="option"][aria-selected]')) break;
    if (i > 0 && el.querySelectorAll(OWA_BODY).length > body.querySelectorAll(OWA_BODY).length + 1) break;
    const sender = senderIn(el, body);
    if (sender) return { root: el, sender };
    if (el.matches('[role="main"]')) break;
  }
  return { root: body.parentElement ?? body, sender: null };
}

const FILE_NAME = /[^\\/:*?"<>|\n\r]{1,120}\.(?:pdf|docx?|docm|dotm|xlsx?|xlsm|xlsb|pptx?|pptm|rtf|txt|csv|zip|rar|7z|gz|iso|img|vhdx?|html?|shtml|svg|xml|eml|msg|ics|one|exe|scr|msi|bat|cmd|ps1|vbs|jse?|wsf|hta|lnk|jar|apk|dmg|pkg|png|jpe?g|gif|webp|heic|tiff?|mp[34]|wav|mov)(?![\w.])/i;

/** Names of the files attached to a message. Outlook shows them; it does not hand their contents to the page. */
function fileNames(root: Element, body: Element): string[] {
  const out = new Set<string>();
  for (const el of Array.from(root.querySelectorAll('[title], [aria-label], [role="option"]')).slice(0, 600)) {
    if (body.contains(el) || el.contains(body)) continue;
    for (const p of [el.getAttribute('title') ?? '', el.getAttribute('aria-label') ?? '']) {
      const m = p.match(FILE_NAME);
      if (m) out.add(m[0].replace(/^(?:open|download|preview|attachment)\s+/i, '').trim());
    }
  }
  return [...out].slice(0, 20);
}

/** Pictures already on screen, copied into the rebuilt email so QR codes in them can be read. Nothing is downloaded. */
function embedPictures(live: Element, clone: Element): number {
  const from = Array.from(live.querySelectorAll('img'));
  const to = Array.from(clone.querySelectorAll('img'));
  let missed = 0;
  let copied = 0;
  from.forEach((img, i) => {
    if (/^(?:data|https?):/i.test(img.getAttribute('src') ?? '') && !/^https?:\/\/[^/]*(?:attachments\.|outlook\.)/i.test(img.src)) return;
    const { naturalWidth: w, naturalHeight: h } = img;
    if (!w || w < 21 || h < 21) return;
    try {
      if (copied >= 12 || w * h > 4_000_000) throw new Error('too many or too large');
      const canvas = img.ownerDocument.createElement('canvas');
      canvas.width = w;
      canvas.height = h;
      canvas.getContext('2d')!.drawImage(img, 0, 0);
      to[i]?.setAttribute('src', canvas.toDataURL('image/png'));
      copied++;
    } catch {
      missed++;
    }
  });
  return missed;
}

function subjectOf(doc: Document, root: Element): string {
  const heading = root.querySelector('[role="heading"]') ?? doc.querySelector('[role="main"] [role="heading"], [role="main"] h1, [role="main"] h2');
  return (heading?.textContent ?? '').replace(/\s+/g, ' ').trim();
}

/** Open messages in the reading pane, each tagged with a stable key. */
export function readOutlookState(doc: Document): GmailState {
  const bodies = Array.from(doc.querySelectorAll(OWA_BODY)).filter((b) => !b.parentElement?.closest(OWA_BODY));
  const messages: GmailMessageRef[] = [];
  for (const body of bodies) {
    if (!(body.textContent ?? '').trim() && !body.querySelector('img, a')) continue;
    const { root, sender } = containerOf(body);
    const subject = subjectOf(doc, root);
    const key = root.getAttribute(OWA_KEY_ATTR) ?? `owa:${hash(`${sender?.address ?? ''}|${subject}|${(body.textContent ?? '').slice(0, 600)}`)}`;
    root.setAttribute(OWA_KEY_ATTR, key);
    if (!messages.some((m) => m.permId === key)) messages.push({ permId: key, legacyId: null, fromName: sender?.name ?? '', fromEmail: sender?.address ?? '', subject });
  }
  return { accountIndex: '0', messages };
}

function encodeHeader(v: string): string {
  // eslint-disable-next-line no-control-regex
  return /^[\x20-\x7e]*$/.test(v) ? v : `=?utf-8?B?${btoa(String.fromCharCode(...new TextEncoder().encode(v)))}?=`;
}

function base64Lines(s: string): string {
  const bytes = new TextEncoder().encode(s);
  let bin = '';
  for (let i = 0; i < bytes.length; i += 8192) bin += String.fromCharCode(...bytes.subarray(i, i + 8192));
  return btoa(bin).replace(/.{76}/g, '$&\r\n');
}

/** Rebuilds an RFC 822 message from the page, so the normal analysis can run on it. */
export function buildOutlookRaw(doc: Document, ref: GmailMessageRef): string | null {
  const root = ref.permId ? doc.querySelector(`[${OWA_KEY_ATTR}="${ref.permId.replace(/["\\]/g, '\\$&')}"]`) : null;
  const body = root?.querySelector(OWA_BODY);
  if (!root || !body) return null;
  const clone = body.cloneNode(true) as Element;
  // Outlook prefixes the email's own classes and ids with x_; keep the structure, drop our marks.
  clone.querySelectorAll('[data-unmask-hl], [data-unmask-banner]').forEach((n) => n.remove());
  const missed = embedPictures(body, clone);
  const files = fileNames(root, body);
  const name = ref.fromName.replace(/["\\\r\n]/g, '');
  const headers = [
    `From: ${ref.fromEmail ? `"${encodeHeader(name)}" <${ref.fromEmail}>` : 'unknown'}`,
    `Subject: ${encodeHeader(ref.subject.replace(/[\r\n]/g, ' '))}`,
    `Message-ID: <${ref.permId}@outlook-web.unmask.invalid>`,
    'X-Unmask-Source: Outlook on the web, read from the page (original headers are not available here)',
    ...(files.length ? [`X-Unmask-Files-Not-Read: ${btoa(String.fromCharCode(...new TextEncoder().encode(JSON.stringify(files))))}`] : []),
    ...(missed ? [`X-Unmask-Pictures-Not-Read: ${missed}`] : []),
    'MIME-Version: 1.0',
    'Content-Type: text/html; charset=utf-8',
    'Content-Transfer-Encoding: base64',
  ];
  return `${headers.join('\r\n')}\r\n\r\n${base64Lines(`<!doctype html><html><body>${clone.innerHTML}</body></html>`)}\r\n`;
}

/** Presses Outlook's own Report button. Outlook then asks what to report it as. */
export function reportInOutlook(doc: Document): { ok: true } | { ok: false; error: string } {
  const b = Array.from(doc.querySelectorAll('button, [role="button"], [role="menuitem"]')).find((e) => /^report(?: phishing| message| junk)?$/i.test((e.getAttribute('aria-label') ?? e.textContent ?? '').trim()));
  if (!b) return { ok: false, error: 'Outlook’s Report button isn’t on screen. In Outlook, use Report → Report phishing above the email, or … → Report.' };
  for (const type of ['mousedown', 'mouseup', 'click']) b.dispatchEvent(new MouseEvent(type, { bubbles: true, cancelable: true }));
  return { ok: true };
}

export const OUTLOOK_SITE: MailSite = {
  home: (doc) => ({ app: 'outlook', origin: doc.location?.origin ?? 'https://outlook.office.com' }),
  findRoot: (doc, key) => doc.querySelector(`[${OWA_KEY_ATTR}="${key.replace(/["\\]/g, '\\$&')}"]`),
  rootOf: (el) => el.closest(`[${OWA_KEY_ATTR}]`),
  keyOfRoot: (root) => root.getAttribute(OWA_KEY_ATTR) ?? '',
  bodyOf: (root) => root.querySelector(OWA_BODY),
  bodySelector: OWA_BODY,
  threadId: (doc) => {
    // The list comes first in the page, so a plain [data-convid] search finds its first row, not the open email.
    const convid = (el: Element | null | undefined) => (el?.getAttribute('data-convid') ?? el?.querySelector('[data-convid]')?.getAttribute('data-convid')) || null;
    const selected = doc.querySelectorAll('[role="option"][aria-selected="true"]');
    const inPane = Array.from(doc.querySelectorAll('[data-convid]')).filter((el) => !el.closest('[role="listbox"], [role="option"]'));
    const id = (selected.length === 1 ? convid(selected[0]) : null) ?? (selected.length === 0 && inPane.length === 1 ? convid(inPane[0]) : null) ?? new URL(doc.location?.href ?? 'about:blank').pathname.match(/\/id\/([^/]+)/)?.[1];
    // Unknown is better than wrong: the verdict would land on someone else's email.
    return id ? `owa:${id}` : null;
  },
  inboxRows: (doc) =>
    Array.from(doc.querySelectorAll('[role="listbox"] [role="option"]')).flatMap((row) => {
      const sender = Array.from(row.querySelectorAll('[title]')).find((el) => EMAIL.test(el.getAttribute('title') ?? ''));
      if (!sender) return [];
      const address = sender.getAttribute('title')!.match(EMAIL)![0];
      const convid = row.getAttribute('data-convid') ?? row.querySelector('[data-convid]')?.getAttribute('data-convid') ?? '';
      return [{ row, sender, address, name: (sender.textContent ?? '').trim(), thread: convid ? `owa:${convid}` : '' }];
    }),
};
