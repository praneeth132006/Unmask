import { analyzeRawEmail } from '../src/core/analyze';
import { mailBytes, mailText, parseEmail } from '../src/core/parse';
import { trimFiles } from '../src/lib/trimRaw';

const latin1 = Uint8Array.from('From: a@b.example\r\nSubject: Hi\r\nContent-Type: text/plain; charset=iso-8859-1\r\nContent-Transfer-Encoding: 8bit\r\n\r\nCaf\u00e9 f\u00fcr dich', (c) => c.charCodeAt(0));

it('keeps the letters of an email in an older character set', async () => {
  const text = mailText(latin1);
  expect(mailBytes(text)).toEqual(latin1);
  expect((await analyzeRawEmail(text)).previewText).toContain('Café für dich');
});

it('leaves UTF-8 mail as it is', () => {
  const b = new TextEncoder().encode('Subject: Zoë €\r\n\r\nhi');
  expect(mailText(b)).toBe('Subject: Zoë €\r\n\r\nhi');
  expect(mailBytes(mailText(b))).toEqual(b);
});

it('shortens attached files but keeps every name and all text', async () => {
  const file = Array(5000).fill('QUJD'.repeat(19)).join('\r\n');
  const raw = ['From: a@b.example', 'Subject: S', 'Content-Type: multipart/mixed; boundary=zz', '', '--zz', 'Content-Type: application/pdf;', ' name="a.pdf"', 'Content-Transfer-Encoding: base64', '', file, '--zz', 'Content-Type: text/plain', '', 'after the file', '--zz--'].join('\r\n');
  const t = trimFiles(raw);
  expect(t.raw.length).toBeLessThan(6000);
  expect(t.files).toEqual(['a.pdf']);
  const mail = await parseEmail(t.raw);
  expect(mail.text).toContain('after the file');
  expect(mail.attachments.map((a) => a.filename)).toEqual(['a.pdf']);
});
