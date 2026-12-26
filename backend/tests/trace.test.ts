import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { findClientRedirect, traceUrl } from '../src/trace';
import { assertAllowedUrl, isBlockedAddress } from '../src/guard';
import { app } from '../src/app';

let server: Server;
let base = '';

beforeAll(async () => {
  server = createServer((req, res) => {
    switch (req.url) {
      case '/a': return void res.writeHead(301, { location: '/b' }).end();
      case '/b': return void res.writeHead(302, { location: `${base}/c` }).end();
      case '/c': return void res.writeHead(200, { 'content-type': 'text/html' }).end('<html><head><meta http-equiv="refresh" content="0; url=/d"></head></html>');
      case '/d': return void res.writeHead(200, { 'content-type': 'text/html' }).end('<script>window.location.href = "http://127.0.0.1:1/never"</script>');
      case '/loop': return void res.writeHead(302, { location: '/loop' }).end();
      case '/final': return void res.writeHead(200, { 'content-type': 'text/html' }).end('<h1>Login</h1>');
      case '/kit': return void res.writeHead(302, { location: '/kit-page' }).end();
      case '/kit-page': return void res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' }).end('<html><head><title>Sign in to your account</title><script src="https://challenges.cloudflare.com/turnstile/v0/api.js"></script></head><body><img src="https://aadcdn.msauth.net/shared/1.0/content/images/microsoft_logo.svg"><div class="cf-turnstile"></div><form><input type="email" name="loginfmt"><input type="password" name="passwd"></form></body></html>');
      case '/bad': return void res.writeHead(302, { location: 'http://[broken' }).end();
      case '/cut': res.writeHead(200, { 'content-type': 'text/html', 'content-length': '999999' }); res.write('<h1>Hel'); return void setTimeout(() => res.destroy(), 20);
      default: return void res.writeHead(404).end();
    }
  });
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
  base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
});
afterAll(() => server.close());

describe('traceUrl', () => {
  it('follows HTTP, meta refresh and JS redirects', async () => {
    const r = await traceUrl(`${base}/a`, { allowPrivate: true });
    expect(r.hops.map((h) => [new URL(h.url).pathname, h.status, h.via])).toEqual([
      ['/a', 301, 'http'],
      ['/b', 302, 'http'],
      ['/c', 200, 'meta-refresh'],
      ['/d', 200, 'javascript'],
      ['/never', 0, undefined],
    ]);
    expect(r.error).toMatch(/Could not connect/);
  });

  it('stops redirect loops', async () => {
    const r = await traceUrl(`${base}/loop`, { allowPrivate: true, maxHops: 5 });
    expect(r.truncated).toBe(true);
  });

  it('returns the final page', async () => {
    const r = await traceUrl(`${base}/final`, { allowPrivate: true });
    expect(r).toMatchObject({ finalUrl: `${base}/final`, truncated: false });
  });

  it('reports a fake Microsoft sign-in behind a CAPTCHA on the final page', async () => {
    const r = await traceUrl(`${base}/kit`, { allowPrivate: true });
    expect(r.landing).toEqual({ captcha: 'Cloudflare Turnstile', fakeLogin: 'Microsoft', relayedLogin: null, passwordField: true, host: '127.0.0.1' });
  });

  it('keeps the steps it saw when a redirect is malformed or the page breaks off', async () => {
    const bad = await traceUrl(`${base}/bad`, { allowPrivate: true });
    expect(bad).toMatchObject({ hops: [{ status: 302 }], error: expect.stringMatching(/valid address/) });
    const cut = await traceUrl(`${base}/cut`, { allowPrivate: true });
    expect(cut).toMatchObject({ hops: [{ status: 200 }], error: expect.stringMatching(/broke/) });
  });

  it('refuses private addresses by default', async () => {
    const r = await traceUrl("http://127.0.0.1/a");
    expect(r.error).toMatch(/private|reserved/);
    expect(r.hops).toEqual([]);
  });
});

describe('guard', () => {
  it.each(['127.0.0.1', '10.1.2.3', '192.168.1.1', '169.254.169.254', '::1', 'fe80::1', '::ffff:10.0.0.1', '::ffff:a00:1', '64:ff9b::a00:1', '64:ff9b:1::1', '2002:a00:1::1', 'fec0::1', '2001:0:1::1', '::7f00:1', '100.64.0.1'])('blocks %s', (ip) => {
    expect(isBlockedAddress(ip)).toBe(true);
  });
  it.each(['8.8.8.8', '1.1.1.1', '2606:4700::1111', '::ffff:8.8.8.8'])('allows %s', (ip) => {
    expect(isBlockedAddress(ip)).toBe(false);
  });
  it('rejects odd schemes, ports and local names', () => {
    expect(() => assertAllowedUrl(new URL('file:///etc/passwd'))).toThrow();
    expect(() => assertAllowedUrl(new URL('http://example.com:22/'))).toThrow(/Port/);
    expect(() => assertAllowedUrl(new URL('http://metadata.internal/'))).toThrow();
    expect(() => assertAllowedUrl(new URL('https://example.com/'))).not.toThrow();
  });
});

describe('findClientRedirect', () => {
  it('ignores relative JS assignments', () => {
    expect(findClientRedirect('<script>location.href = "#top"</script>')).toBeNull();
    expect(findClientRedirect('<script>location.replace("https://x.top/p")</script>')).toEqual({ target: 'https://x.top/p', via: 'javascript' });
  });

  it('decodes each entity once', () => {
    const html = '<meta http-equiv="refresh" content="0; url=https://x.top/a?b=1&amp;c=&amp;#47;&#47;">';
    expect(findClientRedirect(html)?.target).toBe('https://x.top/a?b=1&c=&#47;/');
  });
});

describe('http api', () => {
  it('validates input and sends CORS headers', async () => {
    const missing = await app.request('/api/trace');
    expect(missing.status).toBe(400);
    const res = await app.request('/api/trace?url=http://127.0.0.1/', { headers: { origin: 'chrome-extension://abc' } });
    expect(res.headers.get('access-control-allow-origin')).toBe('*');
    expect(((await res.json()) as { error: string }).error).toMatch(/private|reserved/);
  });
});

describe('ReDoS resistance', () => {
  it('scans pages full of unterminated tags in linear time', () => {
    const evil = '<meta '.repeat(60_000) + 'location'.repeat(20_000);
    const t = performance.now();
    expect(findClientRedirect(evil)).toBeNull();
    expect(performance.now() - t).toBeLessThan(300);
  });

  it('still finds meta refresh in either attribute order', () => {
    expect(findClientRedirect('<meta http-equiv="refresh" content="0; url=https://a.top/x">')?.target).toBe('https://a.top/x');
    expect(findClientRedirect("<META CONTENT='3;URL=https://b.top/y' HTTP-EQUIV='Refresh'>")?.target).toBe('https://b.top/y');
    expect(findClientRedirect('<script>window.location.href = "https://c.top/z"</script>')).toEqual({ target: 'https://c.top/z', via: 'javascript' });
  });
});
