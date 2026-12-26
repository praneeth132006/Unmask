import { describe, expect, it } from 'vitest';
import { cleanDomain, evaluate, lookupPosture } from '../src/lib/domainPosture';
import { lessonFor, LESSONS } from '../src/core/lessons';

const base = { txt: [], dmarc: [], mx: ['mx.example.com'], dkimSelectors: [], mtaSts: [], bimi: [] };

describe('is your domain spoofable?', () => {
  it('grades reject + SPF as protected', () => {
    const p = evaluate('acme.com', { ...base, txt: ['v=spf1 include:_spf.google.com -all'], dmarc: ['v=DMARC1; p=reject; rua=mailto:d@acme.com'], dkimSelectors: ['google'] });
    expect(p.grade).toBe('protected');
    expect(p.checks.filter((c) => c.status === 'bad')).toEqual([]);
  });
  it('calls p=none spoofable and explains the fix', () => {
    const p = evaluate('acme.com', { ...base, txt: ['v=spf1 include:x ~all'], dmarc: ['v=DMARC1; p=none'] });
    expect(p.grade).toBe('spoofable');
    expect(p.checks.find((c) => c.id === 'dmarc')!.fix).toMatch(/quarantine/);
  });
  it('flags missing records, +all and two SPF records', () => {
    expect(evaluate('a.com', base).checks.find((c) => c.id === 'spf')!.status).toBe('bad');
    expect(evaluate('a.com', { ...base, txt: ['v=spf1 +all'] }).checks.find((c) => c.id === 'spf')!.says).toMatch(/every server/);
    expect(evaluate('a.com', { ...base, txt: ['v=spf1 -all', 'v=spf1 ~all'] }).checks[0]!.says).toMatch(/two SPF/);
  });
  it('quarantine is partial', () => {
    expect(evaluate('a.com', { ...base, txt: ['v=spf1 -all'], dmarc: ['v=DMARC1; p=quarantine'] }).grade).toBe('partial');
  });
  const dns = (records: Record<string, string>, status: Record<string, number> = {}) => (u: string) => {
    const name = decodeURIComponent(u.split('name=')[1]!.split('&')[0]!), type = u.endsWith('MX') ? 15 : 16;
    const data = type === 16 ? records[name] : name in records ? '10 mx.example.' : undefined;
    return Promise.resolve({ ok: true, json: async () => ({ Status: status[name] ?? 0, ...(data ? { Answer: [{ type, data: `"${data}"` }] } : {}) }) });
  };
  it('never calls a domain protected when its SPF lets everyone in', () => {
    for (const spf of ['v=spf1 +all', 'v=spf1 include:x all']) expect(evaluate('a.com', { ...base, txt: [spf], dmarc: ['v=DMARC1; p=reject'] }).grade).toBe('spoofable');
  });
  it('follows redirect=, instead of saying it allows anyone', async () => {
    const p = await lookupPosture('acme.com', dns({ 'acme.com': 'v=spf1 redirect=_spf.acme.com', '_spf.acme.com': 'v=spf1 ip4:192.0.2.1 -all', '_dmarc.acme.com': 'v=DMARC1; p=reject' }));
    expect(p.grade).toBe('protected');
    expect(p.checks.find((c) => c.id === 'spf')!.status).toBe('good');
  });
  it('uses the parent domain’s rule for a subdomain', async () => {
    const records = { 'mail.acme.com': 'v=spf1 -all', '_dmarc.acme.com': 'v=DMARC1; p=reject' };
    const p = await lookupPosture('mail.acme.com', dns(records));
    expect(p.grade).toBe('protected');
    expect(p.checks.find((c) => c.id === 'dmarc')!.says).toContain('comes from acme.com');
    expect((await lookupPosture('mail.acme.com', dns({ ...records, '_dmarc.acme.com': 'v=DMARC1; p=reject; sp=none' }))).grade).toBe('spoofable');
  });
  it('does not call a rule for 5% of mail, open subdomains or a broken record protected', () => {
    const with_ = (dmarc: string[]) => evaluate('a.com', { ...base, txt: ['v=spf1 -all'], dmarc });
    expect(with_(['v=DMARC1; p=reject; pct=5']).headline).toContain('only 5% of mail');
    expect(with_(['v=DMARC1; p=reject; sp=none']).grade).toBe('partial');
    expect(with_(['v=DMARC1; p=reject', 'v=DMARC1; p=none']).grade).toBe('spoofable');
    expect(with_(['v=DMARC1; p=rejct']).grade).toBe('spoofable');
  });
  it('grades reject without SPF by its rule: fakes are blocked, not sent to spam', () => {
    const p = evaluate('a.com', { ...base, dmarc: ['v=DMARC1; p=reject'] });
    expect(p.headline).toContain('rejected');
    expect(p.checks.find((c) => c.id === 'spf')!.status).toBe('bad');
  });
  it('counts lookups inside includes, and only real ones', async () => {
    const chain: Record<string, string> = { 'a.com': 'v=spf1 include:mx-a.b.com -all', 'mx-a.b.com': 'v=spf1 ip4:192.0.2.1 -all' };
    expect((await lookupPosture('a.com', dns(chain))).checks.some((c) => c.label === 'SPF lookups')).toBe(false);
    for (let i = 0; i < 12; i++) chain[`s${i}.com`] = `v=spf1 include:s${i + 1}.com -all`;
    chain['a.com'] = 'v=spf1 include:s0.com -all';
    expect((await lookupPosture('a.com', dns(chain))).checks.some((c) => c.label === 'SPF lookups')).toBe(true);
  });
  it('says when a domain does not exist or could not be read, and grades neither', async () => {
    await expect(lookupPosture('nope.com', dns({}, { 'nope.com': 3 }))).rejects.toThrow(/doesn’t exist/);
    await expect(lookupPosture('broken.com', dns({}, { 'broken.com': 2 }))).rejects.toThrow(/couldn’t be read/);
  });
  it('cleans what people type', () => {
    expect(cleanDomain('Bob@Acme.COM')).toBe('acme.com');
    expect(cleanDomain('https://www.acme.co.uk/login?x=1')).toBe('www.acme.co.uk');
    expect(cleanDomain('not a domain')).toBeNull();
  });
  it('reads Google DNS answers', async () => {
    const answers: Record<string, unknown> = {
      'acme.com&type=TXT': { Answer: [{ type: 16, data: '"v=spf1 -all"' }] },
      '_dmarc.acme.com&type=TXT': { Answer: [{ type: 16, data: '"v=DMARC1; p=reject"' }] },
      'acme.com&type=MX': { Answer: [{ type: 15, data: '10 mx.acme.com.' }] },
      'google._domainkey.acme.com&type=TXT': { Answer: [{ type: 16, data: '"v=DKIM1; k=rsa; p=MIIB"' }] },
    };
    const p = await lookupPosture('acme.com', async (u) => ({ ok: true, json: async () => answers[u.split('name=')[1]!] ?? {} }));
    expect(p.grade).toBe('protected');
    expect(p.checks.find((c) => c.id === 'dkim')!.found).toBe('google._domainkey');
    expect(p.checks.find((c) => c.id === 'mx')!.found).toBe('mx.acme.com');
  });
});

describe('lessons', () => {
  it('match finding ids, preferring the most specific', () => {
    expect(lessonFor('sender-lookalike')!.id).toBe('look-alike-domains');
    expect(lessonFor('landing-fake-login-abc123')!.id).toBe('fake-sign-in-pages');
    expect(lessonFor('link-text-mismatch')!.id).toBe('link-text-mismatch');
    expect(lessonFor('link-lookalike')!.id).toBe('look-alike-domains');
    expect(lessonFor('office-macros')!.id).toBe('dangerous-attachments');
    expect(lessonFor('dmarc-pass')).toBeNull();
  });
  it('have unique ids and say what to do', () => {
    expect(new Set(LESSONS.map((l) => l.id)).size).toBe(LESSONS.length);
    for (const l of LESSONS) expect(l.todo.length).toBeGreaterThan(10);
  });
});
