import { personalPart, withoutPersonalPart } from '../src/lib/personalLink';
import { blockedReason, findClientRedirect } from '../src/lib/redirects';

it.each([
  ['https://x.top/login?email=anna%40acme.com', 'address'],
  ['https://x.top/#anna@acme.com', 'address'],
  [`https://x.top/v/${btoa('anna@acme.com')}`, 'address'],
  ['https://x.top/c/a8f3c09b1d77e2c4a1', 'code'],
  ['https://x.top/?id=3f2504e0-4f89-41d3-9a0c-0305e82c3301', 'code'],
  ['https://bit.ly/3xYz9Qa', null],
  ['https://shop.example/summer-sale-2026-offers-for-everyone?page=2', null],
  ['https://example.com/', null],
])('%s → %s', (url, want) => expect(personalPart(url)).toBe(want));

it('takes the personal part out and keeps the rest', () => {
  expect(withoutPersonalPart('https://x.top/login/a8f3c09b1d77e2c4a1/go?e=anna@acme.com#z')).toBe('https://x.top/login/go');
  expect(personalPart(withoutPersonalPart(`https://x.top/v/${btoa('anna@acme.com')}`))).toBeNull();
});

it.each(['http://[::ffff:192.168.1.1]/', 'http://[::ffff:c0a8:101]/', 'http://[64:ff9b::a00:1]/', 'http://[2002:c0a8:101::1]/', 'http://[fec0::1]/', 'http://[2001:0:1::1]/', 'http://router/', 'http://nas.lan/', 'http://localhost./', 'http://printer.home/', 'http://0x7f.1/'])('never contacts %s', (url) => expect(blockedReason(url)).toMatch(/local network/));
it.each(['http://[2606:4700::1111]/', 'http://[64:ff9b::808:808]/', 'https://example.com./'])('still allows %s', (url) => expect(blockedReason(url)).toBeNull());

it('follows a relative script redirect only on a page made for it', () => {
  expect(findClientRedirect('<script>location.href="/next?x=1"</script>')?.target).toBe('/next?x=1');
  expect(findClientRedirect('<script>window.location = "login.php"</script>')?.target).toBe('login.php');
  expect(findClientRedirect(`<script>location.href="/next"</script>${'x'.repeat(5000)}`)).toBeNull();
  expect(findClientRedirect('<script>location.href = "#top"</script>')).toBeNull();
});
