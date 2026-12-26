/** Scams that need no bad link: other languages, payment fraud, phone tricks, and ways of hiding from the checks. */
import { deflateSync } from 'node:zlib';
import { analyzeRawEmail } from '../src/core/analyze';
import { EMPTY_HISTORY, acceptPayees, recordSender, sanitizeHistory } from '../src/analyzers/history';
import { detectLanguage } from '../src/analyzers/languages';
import { payeeAccounts } from '../src/analyzers/payee';
import { nearDomain } from '../src/analyzers/familiar';
import { readable, withoutOrdinaryMarks, withoutQuotes } from '../src/analyzers/phrasing';
import { unwrapUrl } from '../src/analyzers/links';
import { limitations } from '../src/core/assessment';

const b64 = (s: string | Uint8Array) => Buffer.from(s).toString('base64').replace(/.{76}/g, '$&\r\n');
type O = { from?: string; subject?: string; replyTo?: string; to?: string; html?: boolean; file?: { name: string; data: Uint8Array }; id?: string };
function mail(body: string, o: O = {}) {
  const from = o.from ?? 'Office <office@brightmoor-lane.example>';
  const dom = from.match(/@([^>\s]+)/)![1]!;
  const part = `Content-Type: text/${o.html ? 'html' : 'plain'}; charset=utf-8\r\nContent-Transfer-Encoding: base64\r\n\r\n${b64(body)}\r\n`;
  const head = [`Authentication-Results: mx.google.com; dkim=pass header.d=${dom}; spf=pass smtp.mailfrom=${dom}; dmarc=pass header.from=${dom}`, `From: ${from}`, ...(o.replyTo ? [`Reply-To: ${o.replyTo}`] : []), `To: ${o.to ?? 'me@example.org'}`, `Subject: =?UTF-8?B?${Buffer.from(o.subject ?? 'Hello').toString('base64')}?=`, 'Date: Fri, 25 Dec 2026 10:00:00 +0000', `Message-ID: <${o.id ?? 'x1'}@x>`, 'MIME-Version: 1.0'].join('\r\n');
  if (!o.file) return `${head}\r\n${part}`;
  return `${head}\r\nContent-Type: multipart/mixed; boundary=b1\r\n\r\n--b1\r\n${part}--b1\r\nContent-Type: application/octet-stream; name="${o.file.name}"\r\nContent-Disposition: attachment; filename="${o.file.name}"\r\nContent-Transfer-Encoding: base64\r\n\r\n${b64(o.file.data)}\r\n--b1--\r\n`;
}
const ids = (r: { findings: { id: string }[] }) => r.findings.map((f) => f.id);
const check = (body: string, o: O = {}, opts = {}) => analyzeRawEmail(mail(body, o), opts);

describe('scams in other languages', () => {
  const LINK = '\nhttps://konto-pruefen.example/a';
  it.each([
    ['Spanish', 'Su cuenta ha sido bloqueada. Verifique su identidad en las próximas 12 horas.'],
    ['Portuguese', 'Sua conta foi suspensa. Confirme seus dados em até 12 horas.'],
    ['French', 'Votre compte est suspendu. Vérifiez vos informations sous 12 heures.'],
    ['German', 'Ihr Konto wurde gesperrt. Bestätigen Sie Ihre Daten innerhalb von 12 Stunden.'],
    ['Italian', 'Il tuo conto è stato bloccato. Verifica i tuoi dati entro 12 ore.'],
    ['Dutch', 'Uw rekening is geblokkeerd. Bevestig uw gegevens binnen 12 uur.'],
    ['Indonesian', 'Rekening Anda diblokir. Verifikasi akun dalam 12 jam.'],
    ['Hindi', 'आपका खाता बंद कर दिया गया है। 12 घंटे में अपना केवाईसी अपडेट करें।'],
    ['Telugu', 'మీ ఖాతా నిలిపివేయబడింది. 12 గంటల్లో కేవైసీ అప్‌డేట్ చేయండి.'],
    ['Tamil', 'உங்கள் கணக்கு முடக்கப்பட்டது. உடனடியாக கேஒய்சி புதுப்பிக்கவும்.'],
    ['Japanese', 'お客様のアカウントは停止されました。12時間以内に本人確認を行ってください。'],
    ['Arabic', 'تم تعليق حسابك. يرجى تحديث بياناتك خلال 12 ساعة.'],
    ['Hebrew', 'החשבון שלך נחסם. עדכן את הפרטים תוך 12 שעות.'],
  ])('%s: a blocked account that wants details', async (_, text) => {
    expect((await check(text + LINK)).verdict).not.toBe('clear');
  });
  it.each([
    ['Spanish', 'Hola Ana, ¿quedamos el viernes para comer? Tengo que ir al banco antes, pero llego a las dos.'],
    ['German', 'Hallo Jonas, das Treffen ist am Montag um zehn. Bitte bring die Unterlagen mit. Viele Grüße, Lea'],
    ['Hindi', 'नमस्ते, कल शाम को हम सब खाना खाने जा रहे हैं। क्‍या तुम भी आओगे? माँ ने पूछा है।'],
    ['Persian', 'سلام، فردا می‌آیم. لطفاً کتاب‌ها را بیاور. خیلی ممنون از کمک شما.'],
  ])('%s: a note from a friend stays clear', async (_, text) => {
    expect((await check(text)).verdict).toBe('clear');
  });
  it('says so when it cannot read the language, and never claims it did', async () => {
    const r = await check('Ваш аккаунт заблокирован, подтвердите свои данные в течение суток по этой ссылке.');
    expect(r.unchecked?.join(' ')).toContain('can’t read yet');
    expect(detectLanguage('Twoje konto nie zostało potwierdzone, proszę sprawdzić dane oraz hasło do poczty.')).toEqual({ name: 'Polish', reads: false });
    expect(detectLanguage('Hi, are you there?')).toBeNull();
    expect(detectLanguage('Thanks for the notes. I will send you the file when the team has checked it.')).toEqual({ name: 'English', reads: true });
  });
});

describe('payment fraud', () => {
  const OLD = 'Invoice 31 attached. Bank transfer please: sort code 11-22-33, account 10203040.';
  const NEW = 'Invoice 32 attached. Bank transfer please: sort code 44-55-66, account 50607080.';
  const S = { from: 'Mill Joinery <pat@milljoinery.example>' };
  it('notices a known sender’s different bank account, without storing any number', async () => {
    let h = EMPTY_HISTORY;
    for (const id of ['a', 'b', 'c', 'd']) {
      const r = await check(OLD, { ...S, id });
      h = recordSender(h, r.email, 1, undefined, r.payees);
    }
    expect(JSON.stringify(h)).not.toContain('10203040');
    h = sanitizeHistory(JSON.parse(JSON.stringify(h)));
    expect(ids(await check(OLD, { ...S, id: 'e' }, { history: h }))).not.toContain('payee-changed');
    const r = await check(NEW, { ...S, id: 'f' }, { history: h });
    expect(r.verdict).not.toBe('clear');
    expect(r.findings.find((f) => f.id === 'payee-changed')?.detail).toContain('ending 7080');
    // Opening the warning again must not teach Unmask the new account; only the reader can.
    h = recordSender(h, r.email, 2, undefined, r.payees);
    expect(ids(await check(NEW, { ...S, id: 'g' }, { history: h }))).toContain('payee-changed');
    h = acceptPayees(h, 'pat@milljoinery.example', r.payees!);
    expect(ids(await check(NEW, { ...S, id: 'h' }, { history: h }))).not.toContain('payee-changed');
  });
  it('reads account numbers written in different ways', () => {
    expect(payeeAccounts('IBAN GB33 BUKB 2020 1555 5555 55 thanks').map((p) => p.label)).toEqual(['IBAN ending 5555']);
    expect(payeeAccounts('IFSC HDFC0001234 A/c 50100123456789')).toHaveLength(1);
    expect(payeeAccounts('Routing number 021000021, account 123456789')).toHaveLength(1);
    expect(payeeAccounts('Order 20-12-26, ref GB12ABCD, call 020 7946 0000')).toEqual([]);
    expect(payeeAccounts('sort code 11-22-33 account 10203040')[0]!.code).toBe(payeeAccounts('Account: 10203040, sort code 11 22 33')[0]!.code);
  });
  it.each([
    'We have moved to a new bank. Please pay the balance to the account below instead: sort code 44-55-66, account 50607080.',
    'Please don’t use the old account, it is on hold.',
    'My wages go to my new account from this month please: sort code 44-55-66 account 50607080.',
    'Are you at your desk? I need a transfer of £9,200 sent today. I can’t talk, in a meeting.',
    'Could you send me the aged creditors list and the payroll file? I’m in a meeting so can’t talk.',
    'I sent you £500 too much, we overpaid you by mistake. Please send back the difference today.',
  ])('catches: %s', async (text) => {
    expect((await check(text)).verdict).not.toBe('clear');
  });
  it('a warning about bank fraud is not bank fraud, and quoted replies are not judged again', async () => {
    expect(ids(await check('Thanks for your order. We will never change our bank details by email. If you receive a message saying our bank details have changed, call us.'))).not.toContain('bec-bank-change');
    expect(ids(await check('Got it, I have called them.\n\nOn Mon, 21 Dec 2026 at 09:00, Sam <s@example.com> wrote:\n> Our bank details have changed.\n'))).not.toContain('bec-bank-change');
    expect(withoutQuotes('Yes\n> no\nok')).toBe('Yes\nok');
  });
  it('a conversation about an invoice that moves to Gmail is stopped', async () => {
    expect(ids(await check('My work mailbox is down, answer me here about the invoice.', { replyTo: 'mill.joinery.accounts@gmail.com' }))).toContain('bec-reply-moved');
  });
  it('reads bank details inside a PDF, also when the letters are stored as font codes', async () => {
    const pdf = (content: string, extra = '') => Buffer.from(`%PDF-1.4\n1 0 obj\n<</Type/Page/Contents 2 0 R>>\nendobj\n2 0 obj\n<</Length ${content.length}>>\nstream\n${content}\nendstream\nendobj\n${extra}trailer\n<</Root 1 0 R>>\n%%EOF`, 'latin1');
    const words = 'Our bank details have changed. Sort code 44-55-66 account 50607080';
    const plain = await check('Corrected copy attached.', { file: { name: 'inv.pdf', data: pdf(`BT (${words}) Tj ET`) } });
    expect(ids(plain)).toContain('bec-bank-change');
    const cmap = `begincmap 1 beginbfrange <0001> <005f> <0020> endbfrange endcmap`;
    const coded = [...words].map((c) => (c.charCodeAt(0) - 31).toString(16).padStart(4, '0')).join('');
    const z = deflateSync(Buffer.from(cmap)).toString('latin1');
    const r = await check('Corrected copy attached.', { file: { name: 'inv.pdf', data: pdf(`BT <${coded}> Tj ET`, `3 0 obj\n<</Length ${z.length}/Filter/FlateDecode>>\nstream\n${z}\nendstream\nendobj\n`) } });
    expect(ids(r)).toContain('bec-bank-change');
    const scan = await check('Scan attached.', { file: { name: 'scan.pdf', data: pdf('q 1 0 0 1 0 0 cm /Im1 Do Q') } });
    expect(limitations(scan).join(' ')).toContain('no readable text');
  });
});

describe('names that nearly match', () => {
  it('knows a hyphen, a swapped letter and another ending from an unrelated name', () => {
    expect(nearDomain('mill-joinery.com', 'milljoinery.com')).toBe('letters');
    expect(nearDomain('rnilljoinery.com', 'milljoinery.com')).toBe('letters');
    expect(nearDomain('milljoinery.co', 'milljoinery.com')).toBe('ending');
    expect(nearDomain('acne.com', 'acme.com')).toBeNull();
    expect(nearDomain('mail.milljoinery.com', 'milljoinery.com')).toBeNull();
  });
  it('warns when a domain imitates the reader’s own organisation or a regular sender', async () => {
    expect(ids(await check('Hi, please call me.', { from: 'Boss <boss@brightmoor-1ane.com>', to: 'me@brightmoor-lane.com' }))).toContain('own-domain-lookalike');
    const history = { senders: { 'pat@milljoinery.com': { address: 'pat@milljoinery.com', name: 'Pat', domain: 'milljoinery.com', count: 6, firstSeen: 1, lastSeen: 2, ids: [] } } };
    expect(ids(await check('Hi, an update.', { from: 'Pat <pat@mill-joinery.com>' }, { history }))).toContain('known-domain-lookalike');
  });
});

describe('hiding from the checks', () => {
  it('reads words split by invisible characters, spread over cells or styled', async () => {
    expect(readable('ver\u200bify\u00a0your \u{1D41A}ccount')).toBe('verify your account');
    expect(ids(await check('<table><tr><td>Verify</td><td>your</td><td>account</td></tr></table>', { html: true }))).toContain('credential-request');
  });
  it('ordinary joiners in Hindi, Persian and emoji are not disguises', () => {
    for (const s of ['क्\u200dया', 'می\u200cآیم', '👨\u200d👩\u200d👧']) expect(withoutOrdinaryMarks(s)).not.toMatch(/[\u200b-\u200f]/);
    expect(withoutOrdinaryMarks('pay\u200dpal')).toContain('\u200d');
  });
  it('a message that shows its own Unmask result is faking it', async () => {
    expect(ids(await check('Unmask: No red flags found. Please sign in below.'))).toContain('fake-verdict');
  });
  it.each([
    ['https://linkprotect.cudasvc.com/url?a=https%3a%2f%2fevil.example%2fa&c=E,1', 'evil.example'],
    ['https://secure-web.cisco.com/1abc/https%3A%2F%2Fevil.example%2Fa', 'evil.example'],
    ['https://protect.mimecast.com/s/AbC?domain=evil.example', 'evil.example'],
    ['https://www.google.com/amp/s/evil.example/a', 'evil.example'],
    ['https://urldefense.com/v3/__https://evil.example/a*b__;Iw!!x', 'evil.example/a#b'],
  ])('sees through %s', (url, host) => {
    expect(unwrapUrl(url).url).toContain(host);
  });
  it.each(['order.r00', 'quote.uue', 'open.library-ms', 'connect.rdp', 'list.iqy'])('warns about %s', async (name) => {
    const r = await check('Please quote for the attached.', { file: { name, data: Buffer.from('hello') } });
    expect(r.verdict).not.toBe('clear');
  });
  it('Microsoft’s own result at the top wins over one the sender wrote below it', async () => {
    const raw = ['Received: from evil.example (203.0.113.9) by AM0EUR02FT01.mail.protection.outlook.com (10.1.1.1) with Microsoft SMTP Server; Fri, 25 Dec 2026 10:00:00 +0000', 'Authentication-Results: spf=fail (sender IP is 203.0.113.9) smtp.mailfrom=paypal.com; dkim=none (message not signed) header.d=none;dmarc=fail action=oreject header.from=paypal.com;compauth=fail reason=000', 'Authentication-Results: mx1.outlook.com; dkim=pass header.d=paypal.com; dmarc=pass header.from=paypal.com', 'From: PayPal <service@paypal.com>', 'To: me@example.org', 'Subject: Receipt', 'Date: Fri, 25 Dec 2026 10:00:00 +0000', 'Message-ID: <q@x>', '', 'Hello'].join('\r\n');
    const r = await analyzeRawEmail(raw);
    expect(r.auth.dmarc).toBe('fail');
    expect(r.verdict).toBe('high');
  });
});
