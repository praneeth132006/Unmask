import { describe, expect, it } from 'vitest';
import { analyzeRawEmail } from '../src/core/analyze';
import { recapTags, recapText, recapYears, yearRecap } from '../src/lib/recap';
import { addEvent, EMPTY_STATS, sanitizeStats, scamsCaught, streakWeeks, weekSentence, type Stats } from '../src/lib/stats';
import { sanitizeHistory } from '../src/analyzers/history';
import { fixture } from './helpers';

const at = (iso: string) => new Date(`${iso}T12:00:00`);

function year(): Stats {
  let s = EMPTY_STATS;
  const add = (d: string, key: string, verdict: 'clear' | 'suspicious' | 'high', brand?: string, kind?: string) => (s = addEvent(s, { type: 'checked', key, verdict, brand, kind }, at(d)));
  add('2026-03-02', 'a', 'high', 'PayPal', 'credential-phishing');
  add('2026-03-03', 'b', 'high', 'PayPal', 'credential-phishing');
  add('2026-03-04', 'c', 'suspicious', 'DHL', 'callback');
  add('2026-03-09', 'd', 'clear', 'Google');
  add('2026-03-16', 'e', 'clear');
  add('2026-06-01', 'f', 'high', 'Microsoft', 'credential-phishing');
  s = addEvent(s, { type: 'stopped', what: 'link' }, at('2026-06-01'));
  s = addEvent(s, { type: 'checked', key: 'g', verdict: 'high', brand: 'Old' }, at('2025-12-01'));
  return s;
}

describe('yearly recap', () => {
  it('adds up the year from the weekly counts', () => {
    const r = yearRecap(year(), 2026);
    expect(r).toMatchObject({ year: 2026, checked: 6, warned: 4, high: 3, clicksStopped: 1, activeWeeks: 4, longestStreak: 3 });
    expect(r.topBrand).toEqual({ name: 'PayPal', count: 2 });
    expect(r.topKind).toEqual({ label: 'Password phishing', count: 3 });
    expect(r.riskiestWeek).toEqual({ week: '2026-03-02', warned: 3 });
  });

  it('counts brands only for risky emails, and keeps other years apart', () => {
    const r = yearRecap(year(), 2026);
    expect(JSON.stringify(r)).not.toContain('Google');
    expect(yearRecap(year(), 2025).checked).toBe(1);
  });

  it('writes a short text with no email content', () => {
    const t = recapText(yearRecap(year(), 2026));
    expect(t).toContain('6 emails checked, 4 warnings (3 high risk)');
    expect(t).toContain('Most faked: PayPal (2 times)');
    expect(t).toContain('Top trick: Password phishing');
  });

  it('tags a risky email with the brand it faked and its main trick, and a clear one with nothing', async () => {
    const tags = recapTags(await analyzeRawEmail(fixture('phishing-paypal.eml')));
    expect(tags.brand).toBe('PayPal');
    expect(tags.kind).toBeTruthy();
    expect(recapTags(await analyzeRawEmail(fixture('legit-newsletter.eml')))).toEqual({});
  });
});

describe('around New Year', () => {
  const checked = (s: Stats, d: string, key: string) => addEvent(s, { type: 'checked', key, verdict: 'high', brand: 'PayPal' }, at(d));
  it('counts each day in its own year', () => {
    let s = checked(EMPTY_STATS, '2026-12-30', 'a');
    s = checked(s, '2027-01-01', 'b');
    s = checked(s, '2027-01-03', 'c');
    const now = at('2027-01-05');
    expect(yearRecap(s, 2026, now)).toMatchObject({ checked: 1, topBrand: { name: 'PayPal', count: 1 } });
    expect(yearRecap(s, 2027, now)).toMatchObject({ checked: 2, topBrand: { name: 'PayPal', count: 2 } });
    expect(streakWeeks(s, now)).toBe(1);
  });
  it('shows last year first through January, and never a future year', () => {
    let s = checked(EMPTY_STATS, '2026-06-01', 'a');
    s = checked(s, '2027-01-04', 'b');
    s = checked(s, '2028-12-04', 'wrong clock');
    expect(recapYears(s, at('2027-01-05'))).toEqual([2026, 2027]);
    expect(recapYears(s, at('2027-02-05'))).toEqual([2027, 2026]);
    expect(yearRecap(s, 2028, at('2027-02-05')).checked).toBe(0);
  });
  it('counts one email once, however often its link is clicked', () => {
    let s = checked(EMPTY_STATS, '2026-06-01', 'a');
    for (let i = 0; i < 3; i++) s = addEvent(s, { type: 'stopped', what: 'link', key: 'a', high: true }, at('2026-06-01'));
    s = addEvent(s, { type: 'stopped', what: 'reply', key: 'b' }, at('2026-06-01'));
    s = addEvent(s, { type: 'stopped', what: 'reply', key: 'c' }, at('2026-06-01'));
    expect(scamsCaught(s)).toBe(3);
    expect(weekSentence(s.weeks['2026-06-01']!)).toContain('1 risky click and 2 replies to an impostor');
  });
  it('survives damaged storage', () => {
    for (const bad of [undefined, null, 'x', {}, { weeks: 'x' }, { weeks: { '2026-06-01': null, x: {} } }, { weeks: { '2026-06-01': { checked: 'NaN', seen: 4 } } }]) {
      const s = sanitizeStats(bad);
      expect(() => { recapYears(s); addEvent(s, { type: 'checked', key: 'k', verdict: 'clear' }, at('2026-06-01')); }).not.toThrow();
    }
    expect(sanitizeHistory({ senders: { a: 1, b: { address: 'b@c.d', name: 'B', domain: 'c.d', count: 1, firstSeen: 1, lastSeen: 1, ids: [] } } }).senders).toHaveProperty('b');
    expect(sanitizeHistory('zz')).toEqual({ senders: {} });
  });
});
