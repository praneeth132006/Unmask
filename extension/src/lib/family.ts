/**
 * Family mode: for someone who wants a person they trust to look before they
 * act. On a High risk email "Open anyway" and "Reply anyway" are replaced by
 * "Ask <helper>", which opens a ready-written email to that person in the
 * user's own mail app. Nothing goes through Unmask or any server.
 * A PIN can lock Settings so the protection isn't switched off by accident.
 */
import type { Report } from '../core/types';
import { verdictLabel } from '../core/facts';
import { plainSummary } from '../core/plain';

export interface Helper {
  name: string;
  email: string;
  phone?: string;
}

/** Addresses and links are written so they can't be clicked by mistake: paypa1-support[.]xyz. */
const defang = (s: string) => s.replace(/\bhttps?:\/\//gi, 'hxxp://').replace(/([a-z0-9-])\.([a-z]{2,})\b/gi, '$1[.]$2');

export function validHelper(h: Partial<Helper> | undefined): h is Helper {
  return !!h?.email && /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(h.email.trim());
}

/** Where the user reads mail, so "Ask Sam" opens a new message there instead of a mail program they may not have. */
export type MailHome = { app: 'gmail'; account: string } | { app: 'outlook'; origin: string } | null;

/** The message to the helper: what Unmask found, in plain words, with nothing clickable in it. */
export function askHelperText(helper: Helper, report: Report, already?: string): { subject: string; body: string } {
  const p = plainSummary(report);
  const from = report.email.from;
  const body = [
    `Hi ${helper.name.trim() || 'there'},`,
    '',
    'Unmask warned me about an email. Could you look before I do anything with it?',
    '',
    `From: ${from ? `${from.name ? `${from.name} ` : ''}<${defang(from.address)}>` : 'unknown'}`,
    `Subject: ${defang(report.email.subject.slice(0, 160))}`,
    `Unmask says: ${verdictLabel(report)}`,
    ...(p.reasons.length ? ['', 'Why:', ...p.reasons.map((r) => `- ${defang(r)}`)] : []),
    '',
    ...(already ? [`Please help me with this: ${already}`] : ['If I have already clicked, replied, paid or typed a password, I will write it here:']),
    '',
  ].join('\n');
  return { subject: 'Can you check this email for me?', body };
}

/** A new message to the helper, opened in the user's own mail. Nothing is sent until they press Send. */
export function askHelperLink(helper: Helper, report: Report, home: MailHome = null, already?: string): string {
  const { subject, body } = askHelperText(helper, report, already);
  const to = encodeURIComponent(helper.email.trim());
  const s = encodeURIComponent(subject);
  const b = encodeURIComponent(body);
  if (home?.app === 'gmail') return `https://mail.google.com/mail/u/${home.account}/?view=cm&fs=1&to=${to}&su=${s}&body=${b}`;
  if (home?.app === 'outlook') return `${home.origin}/mail/deeplink/compose?to=${to}&subject=${s}&body=${b}`;
  return `mailto:${to.replace(/%40/g, '@')}?subject=${s}&body=${b}`;
}

/**
 * Family mode stops the "anyway" buttons on High risk emails, and on Suspicious ones whose sender
 * couldn't be verified at all (Outlook on the web shows no headers, so its scams score lower).
 */
export function familyBlocks(settings: { familyMode?: boolean }, report: Report | undefined): boolean {
  if (!settings.familyMode || !report) return false;
  return report.verdict === 'high' || (report.verdict === 'suspicious' && !report.auth.raw);
}

export function newSalt(): string {
  return Array.from(crypto.getRandomValues(new Uint8Array(16)), (b) => b.toString(16).padStart(2, '0')).join('');
}

const hex = (b: ArrayBuffer) => Array.from(new Uint8Array(b), (x) => x.toString(16).padStart(2, '0')).join('');
const ROUNDS = 210_000;

/** A slow fingerprint of the PIN, so a copied settings file can't be tried against every PIN in a moment. */
export async function hashPin(pin: string, salt: string): Promise<string> {
  const key = await crypto.subtle.importKey('raw', new TextEncoder().encode(pin), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt: new TextEncoder().encode(salt), iterations: ROUNDS }, key, 256);
  return `pbkdf2:${hex(bits)}`;
}

export async function pinMatches(pin: string, salt: string, hash: string): Promise<boolean> {
  if (!hash) return false;
  if (hash.startsWith('pbkdf2:')) return (await hashPin(pin, salt)) === hash;
  // PINs set before version 0.7.
  return hex(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(`${salt}:${pin}`))) === hash;
}

export interface PinTries { count: number; until: number }

/** Five tries, then a wait that doubles each time: 1 minute, 2, 4 … up to an hour. */
export function afterWrongPin(t: PinTries | undefined, now: number): PinTries {
  const count = (t?.count ?? 0) + 1;
  return { count, until: count < 5 ? 0 : now + Math.min(60, 2 ** (count - 5)) * 60_000 };
}

/** "K7QF-2M9D": written down when the PIN is set, for the day it is forgotten. No look-alike letters. */
export function newRecoveryCode(): string {
  const abc = 'ABCDEFGHJKMNPQRSTUVWXYZ23456789';
  const c = Array.from(crypto.getRandomValues(new Uint8Array(8)), (b) => abc[b % abc.length]).join('');
  return `${c.slice(0, 4)}-${c.slice(4)}`;
}

export const cleanCode = (s: string) => s.toUpperCase().replace(/[^A-Z0-9]/g, '');
