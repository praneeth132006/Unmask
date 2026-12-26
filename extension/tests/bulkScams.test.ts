import { analyzeRawEmail } from '../src/core/analyze';
import { disguisedBrand } from '../src/analyzers/brands';

const mail = (from: string, link: string, body = 'Hello, please see this.') => `From: ${from}\r\nTo: me@my-work.example\r\nSubject: Hello\r\nContent-Type: text/html\r\n\r\n<p>${body} <a href="${link}">Open</a></p>`;
const flags = async (link: string) => (await analyzeRawEmail(mail('Shop <news@shop.example>', link))).links[0]!.flags.map((f) => f.id);
const ids = async (from: string) => (await analyzeRawEmail(mail(from, 'https://shop.example/a'))).findings.map((f) => f.id);

it('knows the link shapes of bulk scam-mailing kits', async () => {
  for (const u of ['https://love.example/4hccDZ2530olMP232bocguwqehc551', 'http://loja.example/4FOZYa3014pgzN1843azgrefrufo4488RIabc', 'http://meta.example/suwzk.php?32=25a08da9e0e3c977a_52']) expect(await flags(u), u).toContain('bulk-kit');
  for (const u of ['https://shop.example/products/1234567', 'https://news.example/2026/12/26/a-long-story-title-here', 'https://api.example/v1/a3f5b2c9d8e7f6a1b2c3d4e5f6a7b8c9', 'https://old.example/index.php?id=32', 'https://youtu.be/dQw4w9WgXcQ']) expect(await flags(u), u).not.toContain('bulk-kit');
});

it('sees a brand name spelt with look-alike letters', () => {
  for (const [name, brand] of [['Mlcrosoft Support', 'Microsoft'], ['Trust WaIIet', 'Trust Wallet'], ['Netfl1x', 'Netflix']]) expect(disguisedBrand(name!)?.name, name).toBe(brand);
  for (const name of ['Microsoft', 'Netflix', 'Bill Williams', 'Illinois Library', 'Paula Miller', 'Lilly Olliver']) expect(disguisedBrand(name), name).toBeNull();
});

it('notes senders on throwaway app addresses, not the company behind them', async () => {
  expect(await ids('KingsChip <noreply@perfect1-b41cf.firebaseapp.com>')).toContain('sender-app-host');
  expect(await ids('Firebase <firebase-noreply@google.com>')).not.toContain('sender-app-host');
});
