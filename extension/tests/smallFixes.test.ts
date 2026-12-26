import { analyzeRawEmail } from '../src/core/analyze';
import { errorText } from '../src/lib/errorText';
import { parsePhishTank } from '../src/integrations/intel';

it('a From line with two senders is called out, a name with a comma is not', async () => {
  const ids = async (from: string) => (await analyzeRawEmail(`From: ${from}\r\nTo: me@example.org\r\nSubject: Hi\r\nDate: Mon, 21 Dec 2026 10:00:00 +0000\r\n\r\nHello`)).findings.map((f) => f.id);
  expect(await ids('ceo@acme.com, x@evil.top')).toContain('from-several');
  expect(await ids('CEO <ceo@acme.com>, X <x@evil.top>')).toContain('from-several');
  expect(await ids('"Chen, Maria (maria@old.com)" <maria@acme.com>')).not.toContain('from-several');
  expect(await ids('ann@acme.com <ann@acme.com>')).not.toContain('from-several');
});

it('explains a failed connection in words, and never takes an error page for an answer', () => {
  expect(errorText(new TypeError('Failed to fetch'), 'VirusTotal')).toMatch(/^VirusTotal couldn’t be reached/);
  expect(errorText(new Error('The key is wrong'))).toBe('The key is wrong');
  expect(() => parsePhishTank({})).toThrow(/other than an answer/);
});
