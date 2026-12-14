import { describe, expect, it } from 'vitest';
import { analyzeRawEmail } from '../src/core/analyze';
import { recapTags, recapText, yearRecap } from '../src/lib/recap';
import { addEvent, EMPTY_STATS, type Stats } from '../src/lib/stats';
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
