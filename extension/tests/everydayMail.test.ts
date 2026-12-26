/** Ordinary mail that used to get a warning, and the scams next to it that must still get one. */
import { analyzeRawEmail } from '../src/core/analyze';
import { indicators } from '../src/lib/reporting';

function mail(from: string, subject: string, body: string, extra = '') {
  const d = from.match(/@([^>]+)/)![1]!;
  return `From: ${from}\r\nTo: me@example.org\r\nSubject: ${subject}\r\nDate: Mon, 21 Dec 2026 10:00:00 +0000\r\nMessage-ID: <a1@${d}>\r\nAuthentication-Results: mx.google.com; dkim=pass header.d=${d}; spf=pass smtp.mailfrom=${d}; dmarc=pass header.from=${d}\r\n${extra}Content-Type: text/plain; charset=utf-8\r\n\r\n${body}\r\n`;
}

it.each([
  ['a café selling gift cards', mail('Corner Cafe <news@cornercafe.example>', 'Christmas gift cards', 'Buy a gift card for someone you love! Gift cards from 10 to 100 at https://cornercafe.example/gifts', 'Reply-To: cornercafe@gmail.com\r\nList-Unsubscribe: <https://cornercafe.example/u>\r\n')],
  ['a warning about gift card scams', mail('IT Help <it@uni.example>', 'Gift card scams', 'Scammers pretend to be professors and ask students to buy gift cards. If you get such an email, do not reply. Amazon gift card requests are always fake.')],
  ['a friend splitting tickets', mail('Sam <sam.k@gmail.com>', 'Concert tickets', 'Hey! Are you free Saturday? I paid for the tickets, can you send me £35 by bank transfer when you get a chance?')],
  ['an invoice through QuickBooks', mail('Green Gardens <quickbooks@notification.intuit.com>', 'Invoice 1042 from Green Gardens', 'Your invoice for $120.00 is ready. Questions? Call us at (415) 555-0132. View invoice https://app.qbo.intuit.com/i/1', 'Reply-To: greengardens@gmail.com\r\n')],
  ['a school notice', mail('Hill School <office@hillschool.example>', 'Lunch balance and trip form', 'Your child has a pending balance of $12 for lunch. Please fill in the trip form by Friday: https://docs.google.com/forms/d/e/abc/viewform')],
  ['a hotel booking', mail('Seaside Hotel <stay@seasidehotel.example>', 'Your booking', 'We look forward to your stay. Please confirm your details at reception when you arrive.')],
])('%s is clear', async (_, raw) => expect((await analyzeRawEmail(raw)).verdict).toBe('clear'));

it.each([
  ['the boss asking for gift cards', mail('Prof Lee <prof.lee.office@gmail.com>', 'Quick favour', 'Are you available? I am in a meeting. I need you to buy 5 Amazon gift cards, scratch them and send me photos of the codes.')],
  ['a fine to pay in gift cards', mail('Tax Office <refunds@taxoffice.example>', 'Final notice', 'You must pay your fine with Apple gift cards today or you will be arrested.')],
])('%s still gets a warning', async (_, raw) => expect((await analyzeRawEmail(raw)).verdict).not.toBe('clear'));

it('a task scam with a pay range is not called clear', async () => {
  const r = await analyzeRawEmail(mail('Emma <emma.hr88@gmail.com>', 'Remote job', 'Hello, I am Emma from Indeed recruitment. Your resume was recommended by several agencies. Flexible work, 60-90 mins a day, earn 200-500 USD daily. Reply YES or contact on Telegram @emma_hr88'));
  expect(r.verdict).not.toBe('clear');
});

describe('a forwarded scam', () => {
  const inside = 'From: PayPal <service@paypa1-secure.top>\nDate: Mon, 21 Dec 2026\nSubject: Your account is limited\nTo: <mum@gmail.com>\n\nHello, please read the attached note.';
  it.each([
    ['Gmail', `Is this real?\n\n---------- Forwarded message ---------\n${inside}`],
    ['Apple Mail', `Is this real?\n\nBegin forwarded message:\n\n${inside}`],
    ['Outlook in German', 'Echt?\n\nVon: PayPal <service@paypa1-secure.top>\nGesendet: Montag\nAn: mum@gmail.com\nBetreff: Konto\n\nHallo'],
  ])('%s: the scammer is the one inside, not Mum', async (_, body) => {
    const r = await analyzeRawEmail(mail('Mum <mum@gmail.com>', 'Fwd: Your account is limited', body));
    expect(r.forwarded?.address).toBe('service@paypa1-secure.top');
    expect(r.verdict).not.toBe('clear');
    expect(indicators(r).senderAddress).toBe('service@paypa1-secure.top');
  });
  it('a reply with a quoted header is not a forward', async () => {
    const r = await analyzeRawEmail(mail('Sam <sam@acme.example>', 'Re: Lunch', 'Yes!\n\nFrom: Ann <ann@acme.example>\nSent: Monday\nTo: Sam\nSubject: Lunch\n\nToday?'));
    expect(r.forwarded).toBeUndefined();
  });
});

it('new bank details with an excuse for the old account are called out, a closed shop account is not', async () => {
  const ids = async (body: string) => (await analyzeRawEmail(mail('Pete <pete@bristolroofing.example>', 'Invoice 2041', body))).verdict;
  expect(await ids('Hi Jo, for this month please pay into the account below, the old one is being audited. Sort 20-11-43 Acc 73920184. Pete')).not.toBe('clear');
  expect(await ids('Hi Jo, the usual car park is closed on Friday, please use the one on Mill Lane. Pete')).toBe('clear');
});
