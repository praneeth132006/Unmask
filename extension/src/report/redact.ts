/**
 * Removes the recipient from a report before it is shared: your addresses, and the personal codes in links
 * that would let someone act as you (unsubscribe, reset and sign-in links carry them).
 */
import type { Report } from '../core/types';
import { getHeaders } from '../core/parse';

const HIDDEN = 'recipient@hidden.example';

/** Every address the email was sent to, from all the headers that name one. */
export function recipientAddresses(report: Report): string[] {
  const { email } = report;
  const text = ['to', 'cc', 'bcc', 'delivered-to', 'x-original-to', 'x-forwarded-to', 'x-forwarded-for', 'envelope-to', 'apparently-to'].flatMap((h) => getHeaders(email, h)).join(' ');
  const received = getHeaders(email, 'received').join(' ').matchAll(/\bfor\s+<?([^\s<>;]+@[^\s<>;]+)>?/gi);
  const found = [...email.to.map((t) => t.address), ...(text.match(/[^\s<>",;:()]+@[^\s<>",;:()]+/g) ?? []), ...[...received].map((m) => m[1]!)];
  const sender = email.from?.address.toLowerCase();
  return [...new Set(found.map((a) => a.toLowerCase()))].filter((a) => a.includes('@') && a !== sender);
}

const escape = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
const b64 = (s: string) => btoa(String.fromCharCode(...new TextEncoder().encode(s))).replace(/=+$/, '');

/** Long values and codes in a link become "…"; the site, path and the names of the values stay. */
export function stripLinkCodes(text: string): string {
  return text.replace(/(\b(?:https?|hxxps?):\/\/[^\s"'<>?#]*)([?#][^\s"'<>]*)/gi, (_, base: string, tail: string) => base + tail.replace(/([=/])([^&=#/]{6,})/g, '$1…').replace(/^([?#])[^&=#/]{12,}$/, '$1…'));
}

export function redactReport(report: Report): Report {
  const addresses = recipientAddresses(report);
  // The address itself, and the disguises trackers use for it: %40, base64 and double encoding.
  const forms = addresses.flatMap((a) => [a, encodeURIComponent(a), encodeURIComponent(encodeURIComponent(a)), a.replace('@', '='), b64(a)]).filter((f) => f.length > 5);
  const re = forms.length ? new RegExp(forms.sort((a, b) => b.length - a.length).map(escape).join('|'), 'gi') : null;
  const names = [...new Set(report.email.to.map((t) => t.name).filter((n) => n && n.length > 3))];
  const nameRe = names.length ? new RegExp(names.map(escape).join('|'), 'gi') : null;
  const clean = (s: string) => {
    let out = re ? s.replace(re, HIDDEN) : s;
    if (nameRe) out = out.replace(nameRe, '[recipient]');
    return stripLinkCodes(out);
  };
  const walk = (v: unknown): unknown => {
    if (typeof v === 'string') return clean(v);
    if (Array.isArray(v)) return v.map(walk);
    if (v && typeof v === 'object') {
      if (ArrayBuffer.isView(v) || v instanceof ArrayBuffer || v instanceof Date || v instanceof Map || v instanceof Set) return v;
      return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, walk(x)]));
    }
    return v;
  };
  return walk(report) as Report;
}
