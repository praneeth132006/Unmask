/** Bank accounts written in an email or invoice, so a changed one can be noticed. */
export interface PayeeAccount {
  /** "sort code 04-00-04, account ending 8888" */
  label: string;
  /** A one-way code for comparing with what this sender gave before. The number itself is never stored. */
  code: string;
}

/** A 53-bit one-way code (cyrb53): enough to compare two numbers on this device. */
function digest(s: string): string {
  let a = 0xdeadbeef, b = 0x41c6ce57;
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    a = Math.imul(a ^ c, 2654435761);
    b = Math.imul(b ^ c, 1597334677);
  }
  a = Math.imul(a ^ (a >>> 16), 2246822507) ^ Math.imul(b ^ (b >>> 13), 3266489909);
  b = Math.imul(b ^ (b >>> 16), 2246822507) ^ Math.imul(a ^ (a >>> 13), 3266489909);
  return (4294967296 * (2097151 & b) + (a >>> 0)).toString(36);
}

function validIban(iban: string): boolean {
  const moved = iban.slice(4) + iban.slice(0, 4);
  let rest = 0;
  for (const c of moved) for (const d of /[A-Z]/.test(c) ? String(c.charCodeAt(0) - 55) : c) rest = (rest * 10 + Number(d)) % 97;
  return rest === 1;
}

/** The numbers written out in full, for a report the user makes for their bank. Never stored. */
export function payeeNumbers(text: string): string[] {
  const out: string[] = [];
  payeeAccounts(text, (kind, id) => {
    const cut = ({ uk: 6, in: 11, us: 9, au: 6 } as Record<string, number>)[kind];
    out.push(cut === undefined ? `IBAN ${id}` : `${({ uk: 'Sort code', in: 'IFSC', us: 'Routing number', au: 'BSB' } as Record<string, string>)[kind]} ${id.slice(0, cut)}, account ${id.slice(cut)}`);
  });
  return out.slice(0, 10);
}

/** Numbers that belong to an account: IBAN, UK sort code, US routing, Indian IFSC and Australian BSB with an account number. */
export function payeeAccounts(text: string, onFull?: (kind: string, id: string) => void): PayeeAccount[] {
  const out = new Map<string, PayeeAccount>();
  const add = (kind: string, id: string, shown: string) => {
    const code = digest(`${kind}:${id}`);
    if (out.has(code)) return;
    out.set(code, { label: shown, code });
    onFull?.(kind, id);
  };
  const near = (from: number, re: RegExp) => text.slice(from, from + 120).match(re)?.[1]?.replace(/[ -]/g, '');
  for (const m of text.matchAll(/\b([A-Z]{2}\d{2}(?: ?[A-Z0-9]{2,4}){3,8})\b/g)) {
    // Words after the number may be swallowed; the longest valid prefix is the IBAN.
    const s = m[1]!.replace(/ /g, '').slice(0, 34);
    for (let n = s.length; n >= 15; n--) if (validIban(s.slice(0, n))) { add('iban', s.slice(0, n), `IBAN ending ${s.slice(n - 4, n)}`); break; }
  }
  for (const m of text.matchAll(/\b(\d{2}[- ]\d{2}[- ]\d{2})\b(?![- ]?\d{4})/g)) {
    const acc = near(m.index! + m[0].length, /^\D{0,40}?(\d{8})\b/) ?? text.slice(Math.max(0, m.index! - 60), m.index!).match(/\b(\d{8})\D{0,30}$/)?.[1];
    if (acc) add('uk', `${m[1]!.replace(/\D/g, '')}${acc}`, `sort code ${m[1]}, account ending ${acc.slice(-4)}`);
  }
  for (const m of text.matchAll(/\b([A-Z]{4}0[A-Z0-9]{6})\b/g)) {
    const acc = near(m.index! + m[0].length, /^\D{0,40}?(\d{9,18})\b/) ?? text.slice(Math.max(0, m.index! - 80), m.index!).match(/\b(\d{9,18})\D{0,40}$/)?.[1];
    if (acc) add('in', `${m[1]}${acc}`, `IFSC ${m[1]}, account ending ${acc.slice(-4)}`);
  }
  for (const m of text.matchAll(/\b(?:routing|aba)(?: (?:number|no\.?|#))?\D{0,12}(\d{9})\b/gi)) {
    const acc = near(m.index! + m[0].length, /^\D{0,40}?(\d{6,17})\b/);
    if (acc) add('us', `${m[1]}${acc}`, `routing ${m[1]}, account ending ${acc.slice(-4)}`);
  }
  for (const m of text.matchAll(/\bbsb\D{0,8}(\d{3}[- ]?\d{3})\b/gi)) {
    const acc = near(m.index! + m[0].length, /^\D{0,40}?(\d{6,10})\b/);
    if (acc) add('au', `${m[1]!.replace(/\D/g, '')}${acc}`, `BSB ${m[1]}, account ending ${acc.slice(-4)}`);
  }
  return [...out.values()].slice(0, 10);
}
