import { analyzeRawEmail } from '../src/core/analyze';
import { buildCaseReport, buildStixBundle, collectIocs, docText } from '../src/report';
import { paymentFacts } from '../src/report/model';

const NOW = new Date('2026-12-20T00:00:00Z');
const mail = (from: string, auth: string, body: string, extra: string[] = []) => [`Authentication-Results: mx.google.com; ${auth}`, `From: ${from}`, 'To: Me <me@my-work.example>', 'Date: Mon, 14 Dec 2026 10:00:00 +0000', 'Message-ID: <x1@mail.example>', ...extra, 'Content-Type: text/html', '', body].join('\r\n');
const SPOOFED = mail('PayPal <service@paypal.com>', 'spf=fail smtp.mailfrom=paypal.com; dkim=none; dmarc=fail header.from=paypal.com',
  '<p>Your account is limited. Verify your password within 24 hours at <a href="https://paypa1-secure.top/login">paypal.com</a> or see <a href="https://www.paypal.com/help">help</a>.</p>', ['Subject: Your account has been limited']);
const roleOf = async (raw: string, value: string) => collectIocs(await analyzeRawEmail(raw)).find((i) => i.value === value)?.role;
type Obj = Record<string, unknown> & { type: string; id: string };

it('never calls an imitated company malicious, and leaves the recipient out', async () => {
  const r = await analyzeRawEmail(SPOOFED);
  expect(r.verdict).toBe('high');
  expect(await roleOf(SPOOFED, 'service@paypal.com')).toBe('spoofed');
  expect(await roleOf(SPOOFED, 'https://paypa1-secure.top/login')).toBe('malicious');
  expect(collectIocs(r).filter((i) => i.role === 'malicious' && /(^|[./@])paypal\.com/.test(i.value))).toEqual([]);
  expect(collectIocs(r).some((i) => i.value.includes('my-work.example'))).toBe(false);
});

it('hunts for the faked email, not for all real mail from that company', async () => {
  const r = await analyzeRawEmail(SPOOFED);
  const text = docText(buildCaseReport(r, { version: '1', now: NOW }));
  expect(text).not.toContain('SenderFromDomain == "paypal.com"');
  expect(text).toContain('AuthenticationDetails has "fail"');
  expect(text).toContain('Do not block it');
});

it('includes the page a traced link really led to', async () => {
  const r = await analyzeRawEmail(SPOOFED);
  const traced = { ...r, traced: [{ from: 'https://paypa1-secure.top/login', urls: ['https://kit-landing.example/a'] }] };
  expect(collectIocs(traced)).toContainEqual({ type: 'url', value: 'https://kit-landing.example/a', role: 'malicious' });
});

it('gives STIX bundles stable ids, the email’s own time and only the scammer’s indicators', async () => {
  const r = await analyzeRawEmail(SPOOFED);
  const make = async (at: Date) => ((await buildStixBundle(r, buildCaseReport(r, { version: '1', now: at, meta: { caseId: 'C1' } }), at)) as { objects: Obj[] }).objects;
  const a = await make(NOW), b = await make(new Date('2026-12-21T00:00:00Z'));
  expect(a.map((o) => o.id)).toEqual(b.map((o) => o.id));
  const report = (o: Obj[]) => o.find((x) => x.type === 'report')!;
  expect(report(a).created).toBe('2026-12-14T10:00:00.000Z');
  expect(report(b).created).toBe(report(a).created);
  expect(report(b).modified).not.toBe(report(a).modified);
  expect(a.filter((o) => o.type === 'indicator').some((o) => String(o.pattern).includes('@paypal.com'))).toBe(false);
  expect(a.some((o) => o.type === 'relationship')).toBe(true);
  const ids = new Set(a.map((o) => o.id));
  for (const id of report(a).object_refs as string[]) expect(ids.has(id)).toBe(true);
});

it('puts the money first when it is a payment scam, with the details as written', async () => {
  const raw = mail('Sam Boss <sam.boss.ceo@gmail.com>', 'spf=pass; dkim=pass header.d=gmail.com; dmarc=pass header.from=gmail.com',
    '<p>Our bank details have changed. Please pay invoice no: INV-2291 for £8,400.00 today by wire transfer to the new account.<br>Account name: Harbour Trading Ltd<br>Sort code 04-00-04 account number 12348888. Keep this confidential.</p>', ['Subject: Urgent payment, new bank details']);
  const r = await analyzeRawEmail(raw);
  const facts = Object.fromEntries(paymentFacts(r));
  expect(facts['Account to be paid']).toContain('12348888');
  expect(facts['Amounts mentioned']).toContain('8,400.00');
  expect(facts['Invoice or reference']).toContain('INV-2291');
  const text = docText(buildCaseReport(r, { version: '1', now: NOW }));
  expect(text.indexOf('If money has been sent')).toBeGreaterThan(0);
  expect(text.indexOf('If money has been sent')).toBeLessThan(text.indexOf('Everyone'));
  expect(text).toContain('Keep the email');
  expect(text).not.toContain('then delete it');
});
