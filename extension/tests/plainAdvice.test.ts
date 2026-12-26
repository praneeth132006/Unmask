import { describe, expect, it } from 'vitest';
import { analyzeRawEmail } from '../src/core/analyze';
import { analyzePasted } from '../src/core/pasted';
import { plainSummary } from '../src/core/plain';
import { analystReport, buildJsonReport } from '../src/lib/reporting';
import { buildCaseReport, docText } from '../src/report/model';

const mail = (subject: string, body: string, from = 'Billing Desk <billing@random-desk-help.top>') =>
  `From: ${from}\nTo: me@example.org\nSubject: ${subject}\nMessage-ID: <a@b.c>\nDate: Mon, 5 Oct 2026 10:00:00 +0000\nContent-Type: text/plain; charset=utf-8\n\n${body}\n`;

describe('what to do now fits the scam', () => {
  it('a phone scam says not to call, not "don’t click its links"', async () => {
    const r = await analyzeRawEmail(mail('Your Norton order', 'Thank you for your order. You were charged $499.99 for Norton 360. If you did not authorize this payment, call our support team at +1 (888) 555-0142 within 24 hours to cancel and get a refund.'));
    expect(r.verdict).not.toBe('clear');
    expect(plainSummary(r).action).toMatch(/Don’t call the number/);
  });
  it('a gift-card request says not to buy or send codes', async () => {
    const r = await analyzeRawEmail(mail('Quick favour', 'Are you at your desk? I need you to buy five $100 Apple gift cards for clients today. Scratch the back and send me the codes. Keep this between us, I am in a meeting.', 'Dana Reyes <ceo.office77@gmail.com>'));
    expect(plainSummary(r).action).toMatch(/Don’t buy gift cards/);
    expect(plainSummary(r).reasons.join(' ')).not.toMatch(/always a scam/);
  });
  it('talks about a message or a link when that is what was pasted', async () => {
    const m = plainSummary(await analyzePasted('USPS: Your package is on hold due to an unpaid $1.99 fee. Pay within 24 hours or it will be returned: https://usps-redelivery-fee.top/pay'));
    expect(JSON.stringify(m)).not.toMatch(/\bemail\b/i);
    expect(m.headline).toMatch(/message/);
    const l = plainSummary(await analyzePasted('paypa1-secure.top/signin'));
    expect(l.headline).toMatch(/link/);
    expect(l.action).toMatch(/Don’t open it/);
  });
});

describe('an unreadable email is never reported as clean', () => {
  it('in the write-up, the JSON and the case report', async () => {
    const r = await analyzeRawEmail('just some words, no headers at all');
    expect(r.notChecked).toBeTruthy();
    expect(analystReport(r, 't')).toMatch(/Not checked/);
    expect(buildJsonReport(r, 't').verdict).toBe('not-checked');
    const text = docText(buildCaseReport(r, { version: 't' }));
    expect(text).toMatch(/Not checked/);
    expect(text).not.toMatch(/No red flags/);
  });
});
