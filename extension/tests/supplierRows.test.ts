import { parseSupplierRows, protectionProblems, sanitizeProtection } from '../src/analyzers/protection';
import { readSetupFile } from '../src/lib/setupFile';
import { safeFileName } from '../src/lib/reporting';

it('reads suppliers copied from a spreadsheet', () => {
  const { list, skipped } = parseSupplierRows('Name\tEmail\nHarbour Print\taccounts@harbourprint.co.uk\n"Smith, Jones & Co",https://www.smithjones.com:443/contact\nBob the Gardener;bob.gardens@gmail.com\nNo address here\n');
  expect(list.brands).toEqual([{ name: 'Harbour Print', domains: ['harbourprint.co.uk'] }, { name: 'Smith, Jones & Co', domains: ['smithjones.com'] }]);
  expect(list.contacts).toEqual([{ name: 'Bob the Gardener', addresses: ['bob.gardens@gmail.com'] }]);
  expect(skipped).toEqual(['No address here']);
});

it('takes domains the way people paste them, and refuses ones that would trust everybody', () => {
  const l = sanitizeProtection({ brands: [{ name: 'Bücher', domains: ['bücher.de'] }], trusted: ['*.acme.com', '@beta.org', 'co.uk', 'gmail.com', 'ann@gmail.com'] });
  expect(l.brands[0]!.domains).toEqual(['xn--bcher-kva.de']);
  expect(l.trusted).toEqual(['acme.com', 'beta.org', 'ann@gmail.com']);
  expect(protectionProblems({ trusted: ['co.uk', 'acme.com'] }).join()).toContain('co.uk');
});

it('imports a file that was saved for an IT admin', () => {
  expect(readSetupFile('{"protectionList":{"Value":{"trusted":["acme.com"]}}}').list.trusted).toEqual(['acme.com']);
});

it('keeps letters of every language in a report’s file name', () => {
  expect(safeFileName('Счёт №5: оплата')).toBe('счёт_5_оплата');
  expect(safeFileName('../../etc/passwd')).toBe('etc_passwd');
});
