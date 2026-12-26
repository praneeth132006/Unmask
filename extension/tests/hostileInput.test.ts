import { analyzeRawEmail } from '../src/core/analyze';
import { verdictLabel } from '../src/core/facts';
import { plainSummary } from '../src/core/plain';
import { inspectLink, unwrapUrl } from '../src/analyzers/links';
import { hiddenEmail } from '../src/analyzers/links';
import { analyzePdf } from '../src/forensics/pdf';
import { MAX_ARCHIVE_INFLATE, pdfStreams, zipEntries, zipRead } from '../src/lib/binary';
import { fixture, makeZip } from './helpers';

const mail = (body: string, extra: string[] = [], type = 'text/html') => [...extra, 'From: PayPal Security <alert@paypa1-secure.top>', 'To: me@example.com', 'Subject: Your account is suspended', 'Date: Fri, 25 Dec 2026 10:00:00 +0000', 'Message-ID: <a@b>', 'MIME-Version: 1.0', `Content-Type: ${type}; charset=utf-8`, '', body].join('\r\n');
const SCAM = '<p>Verify your account within 24 hours or it will be permanently closed.</p><a href="https://paypa1-secure.top/signin">https://www.paypal.com</a>';
const within = async <T>(ms: number, fn: () => T | Promise<T>): Promise<T> => {
  const t = Date.now();
  const r = await fn();
  expect(Date.now() - t).toBeLessThan(ms);
  return r;
};

describe('emails built to break the checks', () => {
  it('ignores ARC step numbers above the standard’s limit instead of counting to them', async () => {
    const r = await within(2000, () => analyzeRawEmail(mail(SCAM, ['ARC-Seal: i=999999999999; cv=pass; d=evil.example'])));
    expect(r.verdict).toBe('high');
    expect(r.forensics.arcProblem).toMatch(/above 50/);
  });

  it.each(['<img src="https://cdn.example.com/50%-off.png">', '<img src="https://cdn.example.com/caf%E9.png">', '<a href="https://urldefense.proofpoint.com/v2/url?u=-zz">x</a>'])('keeps the verdict when an address is badly encoded: %s', async (extra) => {
    const r = await analyzeRawEmail(mail(SCAM + extra));
    expect(r.verdict).toBe('high');
    expect(r.unchecked).toBeUndefined();
  });

  it('never throws on odd link shapes', () => {
    const shapes = ['https://www.google.com/url?q=', 'https://x.safelinks.protection.outlook.com/?url=', 'https://urldefense.proofpoint.com/v1/url?u=', 'https://urldefense.proofpoint.com/v2/url?u=', 'https://urldefense.com/v3/__', 'https://l.facebook.com/l.php?u=', 'https://e.com/?url=', 'https://xn--', 'https://a:%@e.com/', 'https://e.com/#'];
    const ends = ['%', '%zz', '%E9', '-ZZ', 'https-3A__evil.top_-ZZ', '\\\\', '%00', ''];
    for (const s of shapes) for (const e of ends) expect(() => { unwrapUrl(s + e); inspectLink({ href: s + e, text: s, source: 'html' }); }).not.toThrow();
  });

  it('reads the plain address in Proofpoint v1 links', () => {
    expect(unwrapUrl('https://urldefense.proofpoint.com/v1/url?u=http%3A%2F%2Fmy-site.example%2Fa_b&k=1').url).toBe('http://my-site.example/a_b');
  });

  it('reads a PDF full of the word "stream" in one pass', async () => {
    const pdf = new TextEncoder().encode(`%PDF-1.4\n${'stream\n'.repeat(150_000)}`);
    await within(1500, () => pdfStreams(pdf));
    const objs = new TextEncoder().encode(`%PDF-1.4\n${'1 0 obj << >>\n'.repeat(30_000)}${' '.repeat(3_000_000)}`);
    await within(4000, () => analyzePdf(objs));
  });

  it('stops unpacking an archive at a shared limit', async () => {
    const zip = await makeZip(Array.from({ length: 6 }, (_, i) => ({ name: `f${i}.pdf`, data: new Uint8Array(8 * 1024 * 1024), deflate: true })));
    let total = 0;
    for (const e of zipEntries(zip)) total += (await zipRead(zip, e))?.length ?? 0;
    expect(total).toBeLessThanOrEqual(MAX_ARCHIVE_INFLATE);
  });

  it('stays fast on long runs of brackets, dots and letters', async () => {
    await within(3000, () => analyzeRawEmail(mail('<'.repeat(100_000))));
    await within(3000, () => analyzeRawEmail(mail(`https://e.com/a${'.'.repeat(100_000)}`, [], 'text/plain')));
    await within(1000, () => hiddenEmail('a'.repeat(100_000)));
  });
});

describe('emails Unmask could not read', () => {
  it.each([['an empty file', ''], ['random text', 'hello there, this is a shopping list\nmilk\neggs'], ['an Outlook .msg', '\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1 stuff']])('says "Not checked" for %s', async (_, raw) => {
    const bytes = Uint8Array.from(raw, (c) => c.charCodeAt(0));
    const r = await analyzeRawEmail(bytes);
    expect(verdictLabel(r)).toBe('Not checked');
    expect(plainSummary(r).headline).toMatch(/couldn’t check/);
  });

  it('says so for encrypted mail', async () => {
    const r = await analyzeRawEmail(['From: a@example.com', 'Subject: x', 'MIME-Version: 1.0', 'Content-Type: application/pkcs7-mime; name=smime.p7m', 'Content-Transfer-Encoding: base64', 'Content-Disposition: attachment; filename=smime.p7m', '', 'MIAGCSqGSIb3DQEHA6CAMIACAQAx'].join('\r\n'));
    expect(verdictLabel(r)).toBe('Not checked');
    expect(r.notChecked).toMatch(/encrypted/);
  });

  it.each([['message/rfc822', ''], ['application/octet-stream', '; name="report.eml"']])('opens an email attached as %s and judges it', async (type, name) => {
    const inner = fixture('phishing-paypal.eml');
    const b64 = type === 'message/rfc822' ? inner : btoa(String.fromCharCode(...new TextEncoder().encode(inner))).replace(/.{76}/g, '$&\r\n');
    const r = await analyzeRawEmail(['From: Sam <sam@example.com>', 'To: it@example.com', 'Subject: Is this real?', 'MIME-Version: 1.0', 'Content-Type: multipart/mixed; boundary=q', '', '--q', 'Content-Type: text/plain', '', 'Please check this one.', '--q', `Content-Type: ${type}${name}`, 'Content-Disposition: attachment; filename="report.eml"', ...(type === 'message/rfc822' ? [] : ['Content-Transfer-Encoding: base64']), '', b64, '--q--', ''].join('\r\n'));
    expect(r.attachedEmails?.[0]?.report.verdict).toBe('high');
    expect(r.verdict).toBe('high');
    expect(r.findings.some((f) => f.id === 'attached-email-high')).toBe(true);
  });
});
