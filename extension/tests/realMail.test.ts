import { analyzeRawEmail } from '../src/core/analyze';
import { sanitizeProtection } from '../src/analyzers/protection';
import { analyzePasted } from '../src/core/pasted';
import { bareLinks } from '../src/analyzers/links';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';

type O = { subject?: string; body?: string; auth?: 'pass' | 'none' | 'fail' | null; to?: string; extra?: string[]; type?: string };
function mail(from: string, o: O = {}) {
  const dom = from.match(/@([^>\s]+)/)![1]!;
  const auth = { pass: `dkim=pass header.d=${dom}; spf=pass smtp.mailfrom=${dom}; dmarc=pass header.from=${dom}`, none: 'dkim=none (message not signed) header.d=none; dmarc=none action=none header.from=x', fail: `spf=fail smtp.mailfrom=evil.top; dkim=none; dmarc=fail header.from=${dom}` };
  return [...(o.auth === null ? [] : [`Authentication-Results: mx.google.com; ${auth[o.auth ?? 'pass']}`]), ...(o.extra ?? []), `From: ${from}`, `To: ${o.to ?? 'me@example.org'}`, `Subject: ${o.subject ?? 'Your monthly update'}`, 'Date: Fri, 25 Dec 2026 10:00:00 +0000', 'Message-ID: <x1@x>', `Content-Type: ${o.type ?? 'text/html'}; charset=utf-8`, '', o.body ?? '<p>Hello Alex, here is your update for December.</p>'].join('\r\n');
}
const ids = (r: { findings: { id: string; points: number }[] }) => r.findings.filter((f) => f.points > 0).map((f) => f.id);

describe('real senders are left alone', () => {
  it.each([
    'PayPal <service@paypal.co.uk>', 'PayPal <service@paypal.de>', 'Amazon <x@amazon.nl>', 'HDFC Bank InstaAlerts <alerts@hdfcbank.bank.in>', 'HDFC Life <service@hdfclife.com>', 'ICICI Lombard <c@icicilombard.com>',
    'SBI Card <offers@sbicard.com>', 'DHL Express <no-reply@dhl.fr>', 'Walmart Canada <info@walmart.ca>', 'eBay <ebay@ebay.com.au>', 'eBay <ebay@reply.ebay.at>', 'HSBC Bank Australia <x@hsbc.com.au>', 'Contoso IT <it@contoso.onmicrosoft.com>',
    'Google Groups <noreply@googlegroups.com>', 'Maple St via Google Groups <maple@googlegroups.com>', 'Chase Travel <x@chasetravel.com>', 'Dropbox Sign <noreply@mail.hellosign.com>',
  ])('%s', async (from) => {
    const r = await analyzeRawEmail(mail(from));
    expect(ids(r)).toEqual([]);
    expect(r.verdict).toBe('clear');
  });

  it('still catches a brand on a random ending, and a scam tenant', async () => {
    expect((await analyzeRawEmail(mail('PayPal <service@paypal.top>'))).findings.map((f) => f.id)).toContain('brand-impersonation');
    expect((await analyzeRawEmail(mail('Microsoft Support <a@evilcorp.onmicrosoft.com>'))).verdict).not.toBe('clear');
    expect((await analyzeRawEmail(mail('Help <a@paypal-support.onmicrosoft.com>'))).verdict).not.toBe('clear');
    expect((await analyzeRawEmail(mail('HDFC Bank <a@hdfc-kyc.top>'))).verdict).not.toBe('clear');
  });

  it.each(['https://münchen.de/', 'https://सरकारी.भारत/', 'https://президент.рф/'])('does not call %s a scam', async (url) => {
    const r = await analyzeRawEmail(mail('Ann <ann@example.com>', { body: `<a href="${url}">${url.slice(8, -1)}</a>` }));
    expect(ids(r)).toEqual([]);
  });
  it.each(['https://аррӏе.com/', 'https://раураl.com/'])('still catches the imitation %s', async (url) => {
    expect((await analyzeRawEmail(mail('Ann <ann@example.com>', { body: `<a href="${url}">Sign in</a>` }))).verdict).toBe('high');
  });

  it('explains a mailing-list post instead of calling it faked', async () => {
    const list = ['List-Id: Birds <birds.lists.example.net>', 'List-Post: <mailto:birds@lists.example.net>'];
    const h = (p: string, from = 'Sam <sam@small.example.org>', to = 'me@other.example.com') => [`Authentication-Results: mx.google.com; spf=pass smtp.mailfrom=lists.example.net; dkim=fail header.d=small.example.org; dmarc=fail (p=${p}) header.from=x`, ...list, `From: ${from}`, `To: ${to}`, 'Subject: [birds] Owls', '', 'Seen at dusk.'].join('\r\n');
    expect((await analyzeRawEmail(h('NONE'))).findings.map((f) => f.id)).toContain('dmarc-fail-list');
    // List headers are easy to forge, so they excuse nothing where it matters.
    expect((await analyzeRawEmail(h('REJECT'))).findings.map((f) => f.id)).toContain('dmarc-fail');
    expect((await analyzeRawEmail(h('NONE', 'PayPal <a@paypal.com>'))).findings.map((f) => f.id)).toContain('dmarc-fail');
    expect((await analyzeRawEmail(h('NONE', 'Boss <boss@acme.com>', 'me@acme.com'))).findings.map((f) => f.id)).toContain('dmarc-fail');
  });
});

describe('protecting a supplier', () => {
  const list = sanitizeProtection({ brands: [{ name: 'Northgate Timber', domains: ['northgatetimber.co.uk'] }], contacts: [{ name: 'Priya Menon (CEO)', addresses: ['priya@acme.com'] }] });
  const check = (raw: string, protection = list) => analyzeRawEmail(raw, { protection });

  it('leaves its real invoices and colleagues’ mail alone', async () => {
    expect((await check(mail('Northgate Timber Ltd <messaging-service@post.xero.com>', { subject: 'Invoice INV-204 from Northgate Timber' }))).verdict).toBe('clear');
    expect((await check(mail('Jo <jo@harbrook.co.uk>', { subject: 'Northgate Timber delivery short', to: 'me@harbrook.co.uk', auth: 'none' }))).verdict).toBe('clear');
    expect((await check(mail('Buyer <b@customer.example>', { subject: 'PO for Northgate Timber' }))).verdict).toBe('clear');
    expect((await check(mail('Jo <jo@gmail.com>', { subject: 'Fwd: Northgate Timber statement' }))).verdict).toBe('clear');
  });
  it('still catches a fake supplier and a fake boss', async () => {
    expect((await check(mail('Northgate Timber <accounts@northgate-billing.top>'))).verdict).toBe('high');
    expect((await check(mail('Accounts <a@northgatetimbers.co.uk>'))).verdict).toBe('high');
    expect((await check(mail('Priya Menon <priya.menon.ceo@gmail.com>'))).verdict).toBe('high');
  });
  it('the teams guide’s example does not flag the company’s own mail', async () => {
    const md = readFileSync(join(__dirname, '../../docs/TEAMS.md'), 'utf8');
    const example = sanitizeProtection(JSON.parse(md.match(/```json\n(\{\s*"label"[\s\S]*?)```/)![1]!));
    expect(example.contacts.length).toBe(1);
    expect((await check(mail('Tom <tom@acme.com>'), example)).verdict).toBe('clear');
    expect((await check(mail('Tom <tom@acme.com>', { auth: 'none', to: 'x@acme.com' }), example)).verdict).toBe('clear');
    expect((await check(mail('Priya Menon <priya.ceo@gmail.com>'), example)).verdict).toBe('high');
  });
  it('names in other scripts work, and generic words do not', async () => {
    const l = sanitizeProtection({ brands: [{ name: 'भारतीय स्टेट बैंक', domains: ['sbi.co.in'] }, { name: 'Banco do Brasil', domains: ['bb.com.br'] }], contacts: [{ name: 'मीना शर्मा', addresses: ['meena@example.com'] }] });
    expect((await check(mail('भारतीय स्टेट बैंक <a@kyc-update.top>'), l)).verdict).toBe('high');
    expect((await check(mail('मोनू शर्मा <monu@example.net>'), l)).verdict).toBe('clear');
    expect((await check(mail('Bradesco <informativo@banco.bradesco>'), l)).verdict).toBe('clear');
  });
  it('trust clears doubts about who sent it, but not a changed account or a bad link', async () => {
    const l = sanitizeProtection({ ...list, trusted: ['news@northgate-news.example'] });
    expect((await check(mail('Northgate Timber <news@northgate-news.example>'), l)).verdict).toBe('clear');
    expect((await check(mail('Northgate Timber <news@northgate-news.example>', { body: '<a href="https://paypa1-secure.top/x">https://www.paypal.com</a>' }), l)).verdict).toBe('high');
  });
});

describe('links typed without https://', () => {
  it('gives the same answer with and without it', async () => {
    const a = await analyzePasted('Your PayPal is on hold, sign in at paypa1-secure.top/signin');
    const b = await analyzePasted('Your PayPal is on hold, sign in at https://paypa1-secure.top/signin');
    expect(a.verdict).toBe('high');
    expect(a.score).toBe(b.score);
    expect((await analyzeRawEmail(mail('X <x@example.com>', { type: 'text/plain', body: 'Go to paypa1-secure.top/signin' }))).verdict).toBe('high');
    expect((await analyzeRawEmail(mail('X <x@example.com>', { body: '<p>Go to paypa1-secure.top/signin</p>' }))).verdict).toBe('high');
  });
  it('ignores addresses, files and missing spaces', () => {
    expect(bareLinks('Write to ann@example.com about report.pdf, setup.py and CLAUDE.md. Thanks.It was v1.2.3 e.g. fine')).toEqual([]);
    expect(bareLinks('see www.example.com, or example.co.uk/a.')).toEqual(['https://www.example.com', 'https://example.co.uk/a']);
  });
});
