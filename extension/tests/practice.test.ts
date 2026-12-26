import { act, createElement } from 'react';
import { createRoot } from 'react-dom/client';
import { analyzeRawEmail } from '../src/core/analyze';
import { PRACTICE } from '../src/demo/practice';

vi.mock('wxt/browser', () => ({ browser: { storage: { local: { get: async () => ({}), set: async () => {} } }, runtime: { getManifest: () => ({ version: '0' }), getURL: (p: string) => p } } }));
const { Practice, pickRound, seeded, answersCsv } = await import('../src/ui/Practice');
(globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;

describe('practice mode', () => {
  it('mixes scams and real emails in every round', () => {
    for (let seed = 0; seed < 20; seed++) {
      let x = seed + 1;
      const rand = () => ((x = (x * 16807) % 2147483647) / 2147483647);
      const r = pickRound(PRACTICE, 10, rand);
      expect(r).toHaveLength(10);
      expect(new Set(r.map((i) => i.id)).size).toBe(10);
      expect(r.filter((i) => i.scam).length).toBeGreaterThanOrEqual(4);
      expect(r.filter((i) => i.scam).length).toBeLessThanOrEqual(7);
    }
  });

  it('a class code gives everyone the same emails, and a second round avoids the first', () => {
    const ids = (c: string) => pickRound(PRACTICE, 10, seeded(c)).map((i) => i.id);
    expect(ids('Class 7B')).toEqual(ids('class 7b '));
    expect(ids('7B')).not.toEqual(ids('7C'));
    const first = pickRound(PRACTICE, 10, seeded('a'));
    const second = pickRound(PRACTICE, 10, seeded('b'), first.map((i) => i.id));
    expect(second.filter((i) => first.includes(i))).toHaveLength(0);
  });

  it('the answer file is safe to open in a spreadsheet', () => {
    expect(answersCsv([{ id: 'a', subject: '=1+1 "x" ok', scam: true, said: false }])).toBe('subject,answer,you said,correct\r\n"\'=1+1 ""x"" ok","scam","real","no"');
  });

  it.each(PRACTICE.map((p) => [p.id, p] as const))('Unmask agrees with the answer for %s', async (_id, p) => {
    const r = await analyzeRawEmail(p.raw);
    expect(r.verdict === 'clear').toBe(!p.scam);
  });

  it('nothing in a practice email is clickable', async () => {
    const host = document.createElement('div');
    document.body.append(host);
    const root = createRoot(host);
    await act(async () => root.render(createElement(Practice)));
    await act(async () => new Promise((r) => setTimeout(r, 50)));
    const email = host.querySelector('[aria-label="Practice email"]')!;
    expect(email.querySelectorAll('a, img, iframe, form').length).toBe(0);
    expect(host.querySelector('[aria-label="Progress"]')?.textContent).toBe('Email 1 of 10 · 0 right');
    await act(async () => [...host.querySelectorAll('button')].find((b) => b.textContent === 'It’s a scam')!.click());
    await act(async () => new Promise((r) => setTimeout(r, 30)));
    expect(host.querySelector('[role="status"]')?.textContent).toMatch(/^(Right\.|Not this time\.) This email is (a scam|real)\.$/);
    expect(PRACTICE.some((p) => host.textContent!.includes(p.lesson))).toBe(true);
    await act(async () => [...host.querySelectorAll('button')].find((b) => b.textContent === 'Next email')!.click());
    await act(async () => new Promise((r) => setTimeout(r, 30)));
    expect(host.querySelector('[aria-label="Progress"]')?.textContent).toMatch(/^Email 2 of 10 · [01] right$/);
    act(() => root.unmount());
  });
});
