import { describe, expect, it } from 'vitest';
import { analyzeRawEmail } from '../src/core/analyze';
import { matchRadar, mergeFeeds, radarHash, radarIndicators, radarShareable, widelyUsedHashes, sanitizeFeed, subjectShape, type RadarFeed } from '../src/analyzers/radar';
import { buildRadarFeed, parseRadarIssue, tallyReports } from '../src/report/radarFeed';
import { radarIssueUrl } from '../src/ui/components/RadarReport';
import { fixture } from './helpers';

const feedOf = (hashes: string[], reports = 2, source: 'community' | 'scam-watch' = 'community'): RadarFeed => ({
  v: 1,
  updated: '2026-12-01T00:00:00Z',
  entries: hashes.map((h) => ({ h, reports, firstSeen: '2026-12-01T00:00:00Z', source })),
});

describe('Scam radar fingerprints', () => {
  it('turns an email into one-way hashes, without brand-owned or shared sites', async () => {
    const report = await analyzeRawEmail(fixture('phishing-paypal.eml'));
    const ind = await radarIndicators(report);
    expect(ind.length).toBeGreaterThan(0);
    for (const i of ind) expect(i.hash).toMatch(/^[dfasb]:[0-9a-f]{16}$/);
    // Hashes never contain the email's text.
    expect(JSON.stringify(ind.map((i) => i.hash))).not.toMatch(/paypa|@/i);
    expect(ind.some((i) => i.label.includes('paypal.com'))).toBe(false);
  });

  it('hashes are stable and depend on the kind of fingerprint', async () => {
    expect(await radarHash('d', 'evil.top')).toBe(await radarHash('d', 'evil.top'));
    expect(await radarHash('d', 'evil.top')).not.toBe(await radarHash('f', 'evil.top'));
  });

  it('takes names and numbers out of the subject', () => {
    expect(subjectShape('RE: Sam, your invoice #48213 from billing@x.com', ['sam'])).toBe('[name] your invoice 0 from @');
  });

  it('warns on a reported scam website, and adds it to the score', async () => {
    const raw = fixture('phishing-paypal.eml');
    const plain = await analyzeRawEmail(raw);
    const d = (await radarIndicators(plain)).find((i) => i.type === 'd')!;
    const withRadar = await analyzeRawEmail(raw, { radar: feedOf([d.hash], 3) });
    const f = withRadar.findings.find((x) => x.id === 'scam-radar');
    expect(f?.severity).toBe('high');
    expect(f?.detail).toContain('3 Unmask users');
    expect(withRadar.score).toBeGreaterThanOrEqual(plain.score);
  });

  it('needs a strong fingerprint, or the subject and layout together', async () => {
    const report = await analyzeRawEmail(fixture('phishing-paypal.eml'));
    const ind = await radarIndicators(report);
    const weak = ind.filter((i) => i.type === 's' || i.type === 'b');
    expect(matchRadar(ind, feedOf(weak.slice(0, 1).map((i) => i.hash)))).toBeNull();
    if (weak.length === 2) expect(matchRadar(ind, feedOf(weak.map((i) => i.hash)))).not.toBeNull();
  });

  it('does nothing on a legitimate newsletter against a list of other scams', async () => {
    const legit = await analyzeRawEmail(fixture('legit-newsletter.eml'), { radar: feedOf([await radarHash('d', 'evil.top')]) });
    expect(legit.findings.some((f) => f.id === 'scam-radar')).toBe(false);
  });

  it('drops malformed entries from a downloaded list', () => {
    const f = sanitizeFeed({ v: 1, updated: 'x', entries: [{ h: 'd:0123456789abcdef', reports: 2, firstSeen: '', source: 'community' }, { h: 'paypal.com', reports: 9, source: 'community' }, { h: 'd:0123456789abcdef', reports: 0, source: 'community' }] });
    expect(f?.entries).toHaveLength(1);
    expect(sanitizeFeed({ v: 2, entries: [] })).toBeUndefined();
    expect(mergeFeeds(feedOf(['d:0123456789abcdef'], 2), feedOf(['d:0123456789abcdef'], 5))?.entries[0]?.reports).toBe(5);
  });
});

describe('Scam radar list', () => {
  const issue = (user: string, hashes: string[], extra: Partial<{ labels: string[]; createdAt: string; title: string }> = {}) => ({
    user,
    createdAt: extra.createdAt ?? '2026-12-01T00:00:00Z',
    title: extra.title ?? '[radar] PayPal scam fingerprints',
    labels: extra.labels ?? [],
    body: `text\n\`\`\`radar\n${JSON.stringify({ v: 1, h: hashes, brand: 'PayPal' })}\n\`\`\``,
  });
  const H = 'd:0123456789abcdef';

  const now = new Date('2026-12-10T00:00:00Z');

  it('counts people, not issues, and never publishes a report by itself', async () => {
    expect(tallyReports([issue('a', [H]), issue('A', [H]), issue('b', [H])], now)).toMatchObject([{ h: H, reports: 2, brand: 'PayPal' }]);
    expect((await buildRadarFeed([], [], now)).entries).toHaveLength(0);
  });

  it('publishes what a maintainer approved, and drops it when it is old', async () => {
    const ok = { h: H, reports: 2, firstSeen: '2026-12-01T00:00:00Z', brand: 'PayPal' };
    expect((await buildRadarFeed([], [ok], now)).entries).toEqual([{ ...ok, source: 'community' }]);
    expect((await buildRadarFeed([], [{ ...ok, firstSeen: '2026-01-01T00:00:00Z' }], now)).entries).toHaveLength(0);
    expect((await buildRadarFeed([], [{ ...ok, h: 'nonsense' }, null], now)).entries).toHaveLength(0);
  });

  it('ignores rejected, old, foreign and malformed issues', () => {
    expect(tallyReports([
      issue('a', [H], { labels: ['radar-reject'] }),
      issue('c', [H], { createdAt: '2025-01-01T00:00:00Z' }),
      issue('d', [H], { title: 'Bug report' }),
      { ...issue('e', [H]), body: 'no fingerprints' },
    ], now)).toHaveLength(0);
    expect(parseRadarIssue('```radar\n{"v":1,"h":["javascript:alert(1)"]}\n```')).toBeNull();
  });

  it('never shares a faked company, the person’s own organisation or a harmless link', async () => {
    const mail = (auth: string, subject = 'Your invoice is ready') => ['Authentication-Results: mx.google.com; ' + auth, 'From: Accounts <billing@small-bakery.example>', 'To: me@my-work.example', `Subject: ${subject}`, 'Content-Type: text/html', '', '<p>Sign in at <a href="https://paypa1-secure.top/login">PayPal</a> or see <a href="https://my-work.example/help">help</a> and <a href="https://harmless-blog.example/a">a blog</a>.</p>'].join('\r\n');
    const names = async (raw: string) => (await radarShareable(await analyzeRawEmail(raw))).filter((i) => i.type === 'd' || i.type === 'f').map((i) => i.label);
    expect(await names(mail('dmarc=fail header.from=small-bakery.example'))).toEqual(['the website paypa1-secure.top']);
    const pass = 'dkim=pass header.d=small-bakery.example; spf=pass smtp.mailfrom=small-bakery.example; dmarc=pass header.from=small-bakery.example';
    expect(await names(mail(pass))).toContain("the sender's domain small-bakery.example");
    expect(await names(mail(pass, 'Fwd: Your invoice is ready'))).toEqual(['the website paypa1-secure.top']);
  });

  it('can refuse widely used websites by their code alone', async () => {
    const never = await widelyUsedHashes();
    for (const d of ['paypal.com', 'gmail.com', 'dropbox.com']) expect(never.has(await radarHash('d', d))).toBe(true);
    expect(never.has(await radarHash('d', 'evil.top'))).toBe(false);
  });

  it('includes confirmed Scam watch domains straight away', async () => {
    const feed = await buildRadarFeed([{ date: 'Oct 2026', brand: 'Binance', indicators: ['evil[.]top'] }], []);
    expect(feed.entries.map((e) => e.h).sort()).toEqual([await radarHash('d', 'evil.top'), await radarHash('f', 'evil.top')].sort());
    expect(feed.entries.every((e) => e.source === 'scam-watch')).toBe(true);
  });

  it('the report button fills in an issue that only carries the fingerprints', async () => {
    const url = new URL(radarIssueUrl([{ type: 'd', hash: H, label: 'the website evil.top' }], 'PayPal', '0.7.1'));
    const body = url.searchParams.get('body')!;
    expect(url.searchParams.get('title')).toBe('[radar] PayPal scam fingerprints');
    expect(body).not.toContain('evil.top');
    expect(parseRadarIssue(body)).toEqual({ h: [H], brand: 'PayPal' });
  });
});
