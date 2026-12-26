/**
 * Business email compromise (BEC): no malicious link or file, just a
 * convincing request to move money. These checks look for the requests
 * themselves: changed bank details, payment and gift-card asks, and the
 * secrecy / "are you available?" openers that usually come with them.
 */
import type { Finding, ParsedEmail } from '../core/types';
import { FREE_MAIL_DOMAINS } from './brands';
import { registrableDomain, sameOrg } from '../lib/domain';
import { foreignPhrases } from './languages';
import { payeeAccounts, type PayeeAccount } from './payee';
import { getHeaders } from '../core/parse';
import { readable, withoutQuotes } from './phrasing';

const BANK_CHANGE = [
  /\b(new|updated?|changed?|different|revised|amended) (bank(ing)?|account|payment|remittance|wire|payroll) (details|information|info|instructions|account)\b/i,
  /\b(our|my|the) (bank|banking|account) (details|information|account) (has|have) (changed|been (updated|changed|amended))\b/i,
  /\b(change|update) (of |to |our |my )?(bank|banking|payment|payroll|direct deposit) (details|information|account|info)\b/i,
  /\b(update|change) (my|our) direct deposit\b/i,
  /\b(?:we|i)(?:'ve| have)? (?:changed|switched|moved)(?: (?:our|my|to a))?(?: new)? (?:business )?(?:banks?|bank accounts?|account)\b/i,
  /\b(do not|don't) (use|pay (to|into)) the (old|previous) (account|bank)/i,
  /\b(?:wages|salary|pay) (?:go(?:es)?|paid|sent) (?:in)?to my new account\b/i,
  /\baccount on file (?:is|has been) (?:closed|frozen|changed)\b/i,
  // "Pay into the account below, the old one is being audited"
  /\b(?:old|previous|usual|other) (?:one|account|bank)\b[^.!?\n]{0,15}\b(?:is|was|has been|is being)\b[^.!?\n]{0,12}\b(?:audited|under audit|on hold|frozen|closed|blocked|restricted|unavailable)\b/i,
  /\b(?:our|my)\b[^.!?\n]{0,20}\b(?:account|bank)\b[^.!?\n]{0,40}\b(?:being audited|under audit|on hold|been frozen|been closed)\b/i,
  /\b(?:pay|remit|send|transfer)\b[^.!?\n]{0,60}\b(?:following|below|new|different|alternative|other) (?:bank )?account(?: below)?(?: instead)?\b/i,
  /\bhas assigned its invoices\b/i,
];

/** Words that turn an account number into a request to pay somewhere else. */
const CHANGE_CUE = /\b(?:instead|from now on|going forward|no longer|new (?:business )?account|different account|alternative account|hold (?:the|this) payment|before you (?:do|make|send)[^.!?\n]{0,30}(?:run|payment)|with immediate effect)\b/i;

/** "We will never change our bank details by email": a warning about this fraud, not the fraud. */
const WARNING_ABOUT = /\b(?:never|not (?:changed|change)|won't|will not|do(?:es)? not (?:change|send)|if you (?:receive|get)|be aware|beware|watch out|criminals|fraudsters|scammers|protect yourself|pretend(?:ing)? to be)\b/i;

const PAYMENT = [
  /\b(process|make|send|initiate|arrange|release|complete|effect) (a |an |the |this )?(urgent |quick |same[- ]day )?(payment|wire( transfer)?|bank transfer|transfer|remittance)\b/i,
  /\b(outstanding|overdue|unpaid) (invoice|payment|balance)s?|\bpending (invoice|payment)s?\b/i,
  /\b(iban|swift( code)?|bic|routing number|sort code|beneficiary (account|name|bank))\b/i,
  /\bpay (this|the attached) invoice\b/i,
  /\b(?:need|get|want) (?:a |the )?(?:payment|transfer|chaps|bacs)\b[^.!?\n]{0,20}\b(?:sent|made|done|out)\b/i,
  /\b(?:set up|add) (?:a |this )?new (?:payee|supplier|beneficiary)\b/i,
];

const SUM = String.raw`(?:[$€£₹] ?\d[\d,]*(?:\.\d{2})?|\b\d{1,3}(?:,\d{3})+(?:\.\d{2})?|\b\d[\d,]*(?:\.\d{2})? ?(?:usd|eur|gbp|inr|pounds|dollars|euros|k)\b)`;
const MOVE = String.raw`\b(?:pay|paid|send|sent|transfer(?:red)?|wire|get|chaps|bacs|faster payments?|payee|remit)\b`;
/** A sum and a way of sending it, in one sentence. */
const SUM_TO_SEND = new RegExp(`${MOVE}[^.!?\\n]{0,60}${SUM}|${SUM}[^!?\\n]{0,50}${MOVE}`, 'i');
const DEADLINE = /\b(?:today|this (?:morning|afternoon)|right (?:now|away)|asap|immediately|urgent(?:ly)?|before \d{1,2}(?::\d\d)?(?: ?[ap]m)?\b|by (?:noon|midday|close|end of (?:the )?day|\d{1,2}(?::\d\d)? ?[ap]m)|within the hour|straight away)/i;

const GIFT_CARDS = [
  /\b(buy|purchase|get|pick up|grab|need) .{0,40}(?:gift ?cards?|(?:amazon|apple|google play|steam|itunes|visa) vouchers?)\b/i,
  /\b(itunes|apple|google play|steam|amazon|ebay|visa|target|walmart|razer) (gift )?cards?\b/i,
  /\b(scratch|send me|email me|photo of) (off )?(the )?(codes?|pins?|card numbers?|back of the cards?)\b/i,
];

/** Someone wants the cards or their codes sent to them. A shop selling gift cards never writes this. */
const GIFT_ASK = [
  GIFT_CARDS[2]!,
  /\b(?:i need you to|need you to|can you|could you|please|kindly|help me|i want you to|want to|for me to)\b[^.!?\n]{0,40}\b(?:buy|purchase|get|pick up|grab)\b[^.!?\n]{0,40}\b(?:gift ?cards?|vouchers?|cards?)\b/i,
  /\b(?:reimburse|pay you back|refund you)\b/i,
  /\b(?:pay|paid|payment|settle)\b[^.!?\n]{0,40}\b(?:with|by|in|using|via)\b[^.!?\n]{0,15}\bgift ?cards?\b/i,
];

const PRETEXT = [
  /\bare you (?:available|free|around|about|at your desk|in the office)\b(?! (?:tomorrow|next|on|for a (?:quick )?(?:call|chat|coffee|meeting)))/i,
  /\b(keep|treat) (this|it) (confidential|private|between us|discreet|quiet)\b/i,
  /\b(strictly )?confidential\b.{0,40}\b(payment|transfer|acquisition|deal)\b/i,
  /\b(do not|don't) (tell|discuss|mention|call|phone)\b/i,
  /\bi('m| am) (in a meeting|in meetings|on a (flight|plane)|travel(l)?ing|tied up|in a conference)\b/i,
  /\b(quick|small|urgent) (favou?r|task|request)\b/i,
  /\bcan('t| ?not) (talk|take calls?)\b/i,
  /\b(?:no|bad|poor) signal\b/i,
];

/** Lists a fraudster wants before the real attack: who you pay, who owes you, what staff earn. */
const DATA_REQUEST = /\b(?:send|email|forward|share|need|let me have)\b[^.!?\n]{0,60}\b(?:aged (?:debtors?|creditors?|receivables?|payables?)|(?:supplier|vendor|customer|client|staff|employee) (?:contact )?list|payroll (?:file|report|list)|p60s?|w-?2s?(?: forms?)?|outstanding invoices? (?:list|report))\b/i;
const OVERPAID = /\b(?:overpaid|sent you|paid you)\b[^!?\n]{0,120}\b(?:difference|send back|refund|return)\b/i;

function matches(text: string, patterns: RegExp[], unless?: RegExp): string[] {
  const found = new Set<string>();
  for (const p of patterns) {
    for (const m of text.matchAll(new RegExp(p.source, 'gi'))) {
      if (unless) {
        // Judge the sentence the words are in, not only the words.
        const start = Math.max(text.lastIndexOf('. ', m.index!), text.lastIndexOf('! ', m.index!), text.lastIndexOf('? ', m.index!)) + 1;
        const end = text.slice(m.index!).search(/[.!?](?:\s|$)/);
        if (unless.test(text.slice(start, end < 0 ? undefined : m.index! + end))) continue;
      }
      found.add(m[0].toLowerCase());
      break;
    }
  }
  return [...found];
}

const quote = (xs: string[]) => xs.slice(0, 3).map((x) => `"${x}"`).join(', ');

/** The message without what it quotes, and the text of its files: where payment requests are looked for. */
export function paymentText(email: ParsedEmail, visibleText: string, fileText = ''): string {
  // A plain-text email keeps its line breaks, which show where the quoted part starts.
  const body = email.html ? visibleText : withoutQuotes(email.text ?? visibleText);
  return readable(`${email.subject}. ${body} . ${fileText}`);
}

/** `visibleText` is the body without hidden blocks and quoted replies (from the content analyzer). */
export function analyzeBec(email: ParsedEmail, visibleText: string, fileText = '', viaPlatform = false): Finding[] {
  const text = paymentText(email, visibleText, fileText);
  const findings: Finding[] = [];
  const accounts: PayeeAccount[] = payeeAccounts(text);

  const bank = [...matches(text, BANK_CHANGE, WARNING_ABOUT), ...foreignPhrases(text, 'bankChange')];
  if (!bank.length && accounts.length) bank.push(...matches(text, [CHANGE_CUE], WARNING_ABOUT));
  const data = matches(text, [DATA_REQUEST], WARNING_ABOUT);
  const payment = matches(text, PAYMENT, WARNING_ABOUT).filter((p) => !data.some((d) => d.includes(p)));
  const sum = matches(text, [SUM_TO_SEND], WARNING_ABOUT);
  // In a long newsletter a price and the word "today" are far apart and mean nothing together.
  const sumAt = sum.length ? text.toLowerCase().indexOf(sum[0]!) : -1;
  if (sumAt >= 0 && DEADLINE.test(text.slice(Math.max(0, sumAt - 80), sumAt + sum[0]!.length + 80))) payment.push(sum[0]!);
  const giftWords = matches(text, GIFT_CARDS, WARNING_ABOUT);
  const pretext = matches(text, PRETEXT);
  const bulk = getHeaders(email, 'list-unsubscribe').length > 0;
  const giftAsk = giftWords.length > 0 && (matches(text, GIFT_ASK, WARNING_ABOUT).length > 0 || (pretext.length > 0 && !bulk));
  const gift = giftAsk ? giftWords : [];
  const inFile = (xs: string[]) => fileText !== '' && xs.length > 0 && !xs.some((x) => readable(`${email.subject} ${visibleText}`).toLowerCase().includes(x));

  if (bank.length) {
    findings.push({ id: 'bec-bank-change', category: 'content', severity: 'high', points: 25, target: { kind: 'text', phrases: bank }, title: inFile(bank) ? 'An attached file asks you to pay a different bank account' : 'Asks you to pay a different bank account', detail: `Found ${quote(bank)}${accounts.length ? ` with ${accounts[0]!.label}` : ''}. Changed bank details are the most common business-fraud trick, and it also works from a real supplier’s hacked mailbox. Confirm by phone, using a number you already have, before paying.`, plain: 'It asks you to pay into a different bank account. Call them on a number you already have before paying.' });
  }
  if (gift.length) {
    findings.push({ id: 'bec-gift-card', category: 'content', severity: 'high', points: 22, target: { kind: 'text', phrases: gift }, title: 'Asks you to buy gift cards', detail: `Found ${quote(gift)}. No real boss, company or government agency asks to be paid in gift cards.` });
  }
  if (giftWords.length && !giftAsk) {
    findings.push({ id: 'gift-card-mention', category: 'content', severity: 'low', points: bulk ? 0 : 4, target: { kind: 'text', phrases: giftWords }, title: 'Mentions gift cards', detail: `Found ${quote(giftWords)}. That is normal in a shop’s advert. Never send anyone the codes on a card.` });
  }
  if (payment.length) {
    findings.push({ id: 'bec-payment', category: 'content', severity: 'medium', points: 10, target: { kind: 'text', phrases: payment }, title: 'Asks for a payment or transfer', detail: `Found ${quote(payment)}.` });
  }
  const refund = matches(text, [OVERPAID], WARNING_ABOUT);
  if (refund.length) {
    findings.push({ id: 'bec-overpayment', category: 'content', severity: 'high', points: 22, target: { kind: 'text', phrases: refund }, title: 'Says you were overpaid and asks for the difference', detail: 'The first payment is a bad cheque or a stolen card that disappears after you send real money back. Wait until your bank confirms the money has cleared for good.', plain: 'It says you were paid too much and wants the difference back, a classic trick.' });
  }
  const freemail = email.from ? FREE_MAIL_DOMAINS.has(registrableDomain(email.from.domain)) : false;
  if (data.length) {
    findings.push({ id: 'bec-data-request', category: 'content', severity: 'medium', points: freemail || pretext.length ? 20 : 10, target: { kind: 'text', phrases: data }, title: 'Asks for a list of suppliers, customers or staff', detail: `Found ${quote(data)}. Fraudsters collect these lists first, then write to everyone on them with new bank details. Check that the request is real before you send it.` });
  }
  if (pretext.length) {
    const money = payment.length || bank.length || gift.length || data.length;
    findings.push({ id: 'bec-pretext', category: 'content', severity: money ? 'medium' : 'low', points: money ? 10 : 3, target: { kind: 'text', phrases: pretext }, title: 'Uses a secrecy or "are you available?" opener', detail: `Found ${quote(pretext)}. Fraudsters keep you from checking with anyone else.` });
  }

  // Money request + replies going elsewhere or a personal webmail account: the classic CEO-fraud shape.
  const from = email.from;
  const moneyAsk = bank.length + payment.length + gift.length > 0;
  const replyElsewhere = from ? !viaPlatform && email.replyTo.some((r) => r.domain && !sameOrg(r.domain, from.domain)) : false;
  // A company that suddenly wants answers at a Gmail address, in a conversation about money: a taken-over thread.
  const moved = !viaPlatform && !freemail ? email.replyTo.find((r) => r.domain && FREE_MAIL_DOMAINS.has(registrableDomain(r.domain))) : undefined;
  if (moved && /\b(?:pay(?:ment)?|invoice|account|transfer|bank|remittance)\b/i.test(text)) {
    findings.push({ id: 'bec-reply-moved', category: 'content', severity: 'high', points: 22, target: { kind: 'sender' }, title: 'A conversation about money moves to a personal address', detail: `Your reply would go to ${moved.address}, not to ${registrableDomain(from!.domain)}. Fraudsters do this to take over a conversation. Write a new email to the address you already know.`, plain: 'Your reply would go to a personal address, not to the company.' });
  }
  // Many small traders use Gmail; it only fits the pattern together with a rush or another sign.
  const freemailRush = freemail && (DEADLINE.test(text) || bank.length + gift.length > 0);
  if (moneyAsk && (replyElsewhere || freemailRush || pretext.length)) {
    const why = [replyElsewhere && 'replies go to another address', freemailRush && 'it comes from a personal webmail account', pretext.length && 'it asks for secrecy or speed'].filter(Boolean).join(', ');
    findings.push({ id: 'bec-pattern', category: 'content', severity: 'high', points: 15, target: { kind: 'body' }, title: 'Matches the pattern of payment fraud', detail: `A request for money where ${why}. Verify with the person in a separate call or chat before doing anything.` });
  }

  return findings;
}
