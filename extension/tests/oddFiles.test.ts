import { analyzeRawEmail } from '../src/core/analyze';
import { looksLikeEmail, pastedKind } from '../src/core/pasted';
import { findPasswordBox, isPasswordBox } from '../src/lib/loginGuard';
import { fixture } from './helpers';

const RAW = fixture('phishing-paypal.eml');
const utf16 = (s: string) => { const b = new Uint8Array(2 + s.length * 2); b.set([0xff, 0xfe]); for (let i = 0; i < s.length; i++) { b[2 + i * 2] = s.charCodeAt(i) & 255; b[3 + i * 2] = s.charCodeAt(i) >> 8; } return b; };
const enc = (s: string) => new TextEncoder().encode(s);

it.each<[string, string | Uint8Array]>([
  ['a byte-order mark', enc(`\ufeff${RAW}`)],
  ['blank lines first', enc(`\r\n\n${RAW}`)],
  ['UTF-16', utf16(RAW)],
  ['old Mac line ends', RAW.replace(/\r?\n/g, '\r')],
  ['old Mac line ends as bytes', enc(RAW.replace(/\r?\n/g, '\r'))],
])('reads a scam saved with %s', async (_n, raw) => {
  const r = await analyzeRawEmail(raw);
  expect(r.verdict).toBe('high');
  expect(r.email.from?.address).toBe((await analyzeRawEmail(RAW)).email.from?.address);
});

it('still sees pasted text as an email with a byte-order mark or old line ends', () => {
  expect(looksLikeEmail(`\ufeff\n${RAW}`)).toBe(true);
  expect(pastedKind(RAW.replace(/\r?\n/g, '\r'))).toBe('email');
});

it('finds password boxes dressed up as text boxes, and leaves other boxes alone', () => {
  const box = (html: string) => { document.body.innerHTML = html; return document.querySelector('input')!; };
  expect(isPasswordBox(box('<input type="password">'))).toBe(true);
  expect(isPasswordBox(box('<input type="text" name="user_password">'))).toBe(true);
  expect(isPasswordBox(box('<input type="text" autocomplete="current-password">'))).toBe(true);
  expect(isPasswordBox(box('<input type="text" name="search" placeholder="Search">'))).toBe(false);
  expect(isPasswordBox(box('<input type="checkbox" name="show-password">'))).toBe(false);
  document.body.innerHTML = '<input name="q">';
  expect(findPasswordBox(document)).toBeNull();
});
