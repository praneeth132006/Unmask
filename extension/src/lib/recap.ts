/**
 * "Your year with Unmask": a shareable recap built only from the counts kept
 * on this device. No email, sender or link is in it: just numbers, the names
 * of the companies scammers pretended to be, and the kinds of tricks.
 */
import { attackLabel, hypotheses } from '../core/assessment';
import { claimedBrand } from '../core/plain';
import type { Report } from '../core/types';
import type { Stats, WeekStats } from './stats';

/** What a risky email adds to the yearly counts: the brand it faked and its main trick. Nothing else. */
export function recapTags(report: Report): { brand?: string; kind?: string } {
  if (report.verdict === 'clear') return {};
  const brand = claimedBrand(report) ?? undefined;
  const kind = hypotheses(report)[0]?.kind;
  return { ...(brand ? { brand } : {}), ...(kind ? { kind } : {}) };
}

export interface YearRecap {
  year: number;
  checked: number;
  warned: number;
  high: number;
  clicksStopped: number;
  repliesStopped: number;
  topBrand: { name: string; count: number } | null;
  topKind: { label: string; count: number } | null;
  /** Monday of the week with the most warnings. */
  riskiestWeek: { week: string; warned: number } | null;
  activeWeeks: number;
  longestStreak: number;
  quizBest: number | null;
}

function top(maps: (Record<string, number> | undefined)[]): { name: string; count: number } | null {
  const sum: Record<string, number> = {};
  for (const m of maps) for (const [k, v] of Object.entries(m ?? {})) sum[k] = (sum[k] ?? 0) + v;
  const best = Object.entries(sum).sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))[0];
  return best ? { name: best[0], count: best[1] } : null;
}

const nextWeek = (week: string) => {
  const [y, m, d] = week.split('-').map(Number);
  const t = new Date(y!, m! - 1, d! + 7);
  return `${t.getFullYear()}-${String(t.getMonth() + 1).padStart(2, '0')}-${String(t.getDate()).padStart(2, '0')}`;
};

export function yearRecap(stats: Stats, year: number): YearRecap {
  const weeks = Object.entries(stats.weeks).filter(([k]) => k.startsWith(`${year}-`)).sort(([a], [b]) => a.localeCompare(b));
  const list: WeekStats[] = weeks.map(([, w]) => w);
  const sum = (f: (w: WeekStats) => number) => list.reduce((n, w) => n + (f(w) || 0), 0);
  let longest = 0, run = 0, prev = '';
  for (const [k, w] of weeks) {
    if (!w.checked) { run = 0; prev = k; continue; }
    run = prev && nextWeek(prev) === k && run ? run + 1 : 1;
    longest = Math.max(longest, run);
    prev = k;
  }
  const risky = weeks.filter(([, w]) => w.warned > 0).sort(([a, x], [b, y]) => y.warned - x.warned || a.localeCompare(b))[0];
  const kind = top(list.map((w) => w.kinds));
  return {
    year,
    checked: sum((w) => w.checked),
    warned: sum((w) => w.warned),
    high: sum((w) => w.high),
    clicksStopped: sum((w) => w.clicksStopped),
    repliesStopped: sum((w) => w.repliesStopped),
    topBrand: top(list.map((w) => w.brands)),
    topKind: kind ? { label: attackLabel(kind.name), count: kind.count } : null,
    riskiestWeek: risky ? { week: risky[0], warned: risky[1].warned } : null,
    activeWeeks: list.filter((w) => w.checked > 0).length,
    longestStreak: longest,
    quizBest: stats.practice?.rounds ? stats.practice.best : null,
  };
}

const n = (x: number) => x.toLocaleString('en-US');
const plural = (x: number, one: string, many = `${one}s`) => `${n(x)} ${x === 1 ? one : many}`;

export function weekLabel(week: string): string {
  const [y, m, d] = week.split('-').map(Number);
  return new Date(y!, m! - 1, d!).toLocaleDateString('en-GB', { day: 'numeric', month: 'short' });
}

/** The recap as a short text, for chats and posts. */
export function recapText(r: YearRecap): string {
  const stopped = r.clicksStopped + r.repliesStopped;
  return [
    `🛡️ My ${r.year} with Unmask`,
    `${plural(r.checked, 'email')} checked, ${plural(r.warned, 'warning')} (${n(r.high)} high risk).`,
    stopped ? `${plural(stopped, 'risky click or reply', 'risky clicks and replies')} stopped before they happened.` : '',
    r.topBrand ? `Most faked: ${r.topBrand.name} (${plural(r.topBrand.count, 'time')}).` : '',
    r.topKind ? `Top trick: ${r.topKind.label}.` : '',
    r.longestStreak > 1 ? `Longest streak: ${r.longestStreak} weeks protected.` : '',
    'Counted only on my own device. Free and open source: praneeth132006.github.io/Unmask',
  ].filter(Boolean).join('\n');
}

/** A 1080×1350 picture of the recap (the 4:5 size chat apps and social feeds show in full). */
export function drawRecapCard(r: YearRecap, canvas: HTMLCanvasElement, logo?: CanvasImageSource): void {
  const W = 1080, H = 1350, P = 84;
  canvas.width = W;
  canvas.height = H;
  const ctx = canvas.getContext('2d')!;
  const font = (size: number, weight = 400) => `${weight} ${size}px Inter, ui-sans-serif, system-ui, -apple-system, 'Segoe UI', Roboto, sans-serif`;
  const LIME = '#9bd14c', TEXT = '#f1f3ee', DIM = '#9ea3a0', CARD = 'rgba(255,255,255,0.045)', LINE = 'rgba(255,255,255,0.09)';

  ctx.fillStyle = '#0c0e0f';
  ctx.fillRect(0, 0, W, H);
  const glow = ctx.createRadialGradient(W * 0.9, H * 0.05, 0, W * 0.9, H * 0.05, 760);
  glow.addColorStop(0, 'rgba(155,209,76,0.28)');
  glow.addColorStop(1, 'rgba(155,209,76,0)');
  ctx.fillStyle = glow;
  ctx.fillRect(0, 0, W, H);

  // Brand
  if (logo) ctx.drawImage(logo, P, P - 8, 64, 64);
  ctx.font = font(34, 700);
  ctx.fillStyle = TEXT;
  ctx.fillText('Unmask', P + (logo ? 82 : 0), P + 36);
  ctx.font = font(26, 600);
  ctx.fillStyle = LIME;
  ctx.textAlign = 'right';
  ctx.fillText(`${r.year} recap`, W - P, P + 34);
  ctx.textAlign = 'left';

  // Headline number
  ctx.font = font(30, 500);
  ctx.fillStyle = DIM;
  ctx.fillText(`This year, Unmask checked`, P, 260);
  ctx.font = font(148, 800);
  ctx.fillStyle = TEXT;
  ctx.fillText(n(r.checked), P - 6, 400);
  ctx.font = font(40, 700);
  ctx.fillStyle = LIME;
  ctx.fillText(r.checked === 1 ? 'email for me.' : 'emails for me.', P, 462);

  // Tiles
  const stopped = r.clicksStopped + r.repliesStopped;
  const tiles: [string, string][] = [
    [n(r.warned), r.warned === 1 ? 'warning' : 'warnings'],
    [n(r.high), 'high-risk scams'],
    [n(stopped), stopped === 1 ? 'risky click or reply stopped' : 'risky clicks & replies stopped'],
    [n(r.longestStreak), r.longestStreak === 1 ? 'week streak' : 'week streak, longest'],
  ];
  const tw = (W - 2 * P - 24) / 2, th = 170;
  tiles.forEach(([big, small], i) => {
    const x = P + (i % 2) * (tw + 24), y = 530 + Math.floor(i / 2) * (th + 24);
    ctx.fillStyle = CARD;
    roundRect(ctx, x, y, tw, th, 28);
    ctx.fill();
    ctx.strokeStyle = LINE;
    ctx.lineWidth = 2;
    ctx.stroke();
    ctx.font = font(72, 800);
    ctx.fillStyle = i === 2 && stopped ? LIME : TEXT;
    ctx.fillText(big, x + 32, y + 92);
    ctx.font = font(26, 500);
    ctx.fillStyle = DIM;
    ctx.fillText(small, x + 32, y + 138);
  });

  // Facts
  const facts: [string, string][] = [];
  if (r.topBrand) facts.push(['Most faked', `${r.topBrand.name} · ${plural(r.topBrand.count, 'time')}`]);
  if (r.topKind) facts.push(['Top trick', r.topKind.label]);
  if (r.riskiestWeek) facts.push(['Riskiest week', `${weekLabel(r.riskiestWeek.week)} · ${plural(r.riskiestWeek.warned, 'warning')}`]);
  if (r.quizBest !== null) facts.push(['Best quiz score', `${r.quizBest}%`]);
  if (!facts.length) facts.push(['Protected', `${plural(r.activeWeeks, 'week')} this year`]);
  let y = 990;
  for (const [k, v] of facts.slice(0, 3)) {
    ctx.strokeStyle = LINE;
    ctx.beginPath();
    ctx.moveTo(P, y - 52);
    ctx.lineTo(W - P, y - 52);
    ctx.stroke();
    ctx.font = font(28, 500);
    ctx.fillStyle = DIM;
    ctx.fillText(k, P, y);
    ctx.font = font(30, 700);
    ctx.fillStyle = TEXT;
    ctx.textAlign = 'right';
    ctx.fillText(fit(ctx, v, W - 2 * P - 260), W - P, y);
    ctx.textAlign = 'left';
    y += 84;
  }

  ctx.font = font(24, 500);
  ctx.fillStyle = '#6f7471';
  ctx.fillText('Counted on my own device · free and open source', P, H - 96);
  ctx.fillStyle = LIME;
  ctx.font = font(24, 600);
  ctx.fillText('praneeth132006.github.io/Unmask', P, H - 60);
}

function fit(ctx: CanvasRenderingContext2D, text: string, width: number): string {
  if (ctx.measureText(text).width <= width) return text;
  let t = text;
  while (t.length > 1 && ctx.measureText(`${t}…`).width > width) t = t.slice(0, -1);
  return `${t}…`;
}

function roundRect(ctx: CanvasRenderingContext2D, x: number, y: number, w: number, h: number, r: number): void {
  ctx.beginPath();
  ctx.moveTo(x + r, y);
  ctx.arcTo(x + w, y, x + w, y + h, r);
  ctx.arcTo(x + w, y + h, x, y + h, r);
  ctx.arcTo(x, y + h, x, y, r);
  ctx.arcTo(x, y, x + w, y, r);
  ctx.closePath();
}
