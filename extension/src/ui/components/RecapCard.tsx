import { useEffect, useRef, useState } from 'react';
import { drawRecapCard, recapText, yearRecap, type YearRecap } from '../../lib/recap';
import type { Stats } from '../../lib/stats';
import { loadStats } from '../../lib/statsStore';
import { Button } from './ui';
import { Icon } from './Icon';

/** Years with something counted, newest first. */
export function recapYears(stats: Stats): number[] {
  const years = new Set(Object.entries(stats.weeks).filter(([, w]) => w.checked > 0).map(([k]) => Number(k.slice(0, 4))));
  return [...years].filter(Number.isFinite).sort((a, b) => b - a);
}

function loadLogo(): Promise<HTMLImageElement | undefined> {
  return new Promise((resolve) => {
    const img = new Image();
    img.onload = () => resolve(img);
    img.onerror = () => resolve(undefined);
    img.src = '/icon/128.png';
  });
}

/** "Your 2026 with Unmask": a picture to save or share, made from this device's counts only. */
export function RecapCard() {
  const [stats, setStats] = useState<Stats | null>(null);
  const [year, setYear] = useState<number | null>(null);
  const [open, setOpen] = useState(false);
  const [preview, setPreview] = useState('');
  const [state, setState] = useState<'' | 'copied' | 'saved' | 'text' | 'shared'>('');
  const canvas = useRef<HTMLCanvasElement | null>(null);

  useEffect(() => {
    void loadStats().then((s) => {
      setStats(s);
      setYear(recapYears(s)[0] ?? null);
    });
  }, []);

  const recap: YearRecap | null = stats && year ? yearRecap(stats, year) : null;

  useEffect(() => {
    if (!open || !recap) return;
    let cancelled = false;
    void loadLogo().then((logo) => {
      if (cancelled) return;
      const c = (canvas.current ??= document.createElement('canvas'));
      drawRecapCard(recap, c, logo);
      setPreview(c.toDataURL('image/png'));
    });
    return () => { cancelled = true; };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open, year, stats]);

  if (!stats || !recap || !recap.checked) return null;
  const years = recapYears(stats);
  const blob = () => new Promise<Blob | null>((resolve) => (canvas.current ? canvas.current.toBlob(resolve, 'image/png') : resolve(null)));
  const fileName = `unmask-${recap.year}-recap.png`;
  const save = async () => {
    const b = await blob();
    if (!b) return;
    const a = document.createElement('a');
    a.href = URL.createObjectURL(b);
    a.download = fileName;
    a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 1000);
    setState('saved');
  };
  const copy = async () => {
    const b = await blob();
    try {
      if (!b) throw new Error('no image');
      await navigator.clipboard.write([new ClipboardItem({ 'image/png': b })]);
      setState('copied');
    } catch {
      await save();
    }
  };
  const share = async () => {
    const b = await blob();
    const files = b ? [new File([b], fileName, { type: 'image/png' })] : [];
    const data = { title: `My ${recap.year} with Unmask`, text: recapText(recap), files };
    try {
      if (files.length && navigator.canShare?.(data)) await navigator.share(data);
      else if (navigator.share) await navigator.share({ title: data.title, text: data.text });
      else throw new Error('no share');
      setState('shared');
    } catch (e) {
      if ((e as Error)?.name === 'AbortError') return;
      await navigator.clipboard.writeText(recapText(recap));
      setState('text');
    }
  };

  return (
    <div className="mx-auto mt-3 max-w-[340px] overflow-hidden rounded-2xl border border-[var(--accent-border)] bg-[var(--surface)] text-left text-xs shadow-[var(--shadow)]" data-testid="recap-card">
      <button type="button" className="flex w-full items-center gap-3 px-3 py-2.5 text-left" aria-expanded={open} onClick={() => setOpen((o) => !o)}>
        <span className="grid h-8 w-8 shrink-0 place-items-center rounded-lg bg-[var(--accent-soft)] text-[var(--accent)]"><Icon name="shield" className="h-4 w-4" /></span>
        <span className="min-w-0 flex-1">
          <span className="block text-[13px] font-semibold text-[var(--text)]">Your {recap.year} with Unmask</span>
          <span className="block text-[11px] text-[var(--text-3)]">{recap.checked.toLocaleString('en-US')} checked · {recap.warned.toLocaleString('en-US')} warnings · a picture to share</span>
        </span>
        <span className="text-[var(--text-3)]" aria-hidden="true">{open ? '▴' : '▾'}</span>
      </button>
      {open && (
        <div className="border-t border-[var(--border)] px-3 pb-3 pt-2.5">
          {years.length > 1 && (
            <div className="mb-2 flex gap-1.5" role="group" aria-label="Year">
              {years.map((y) => (
                <button key={y} type="button" aria-pressed={y === year} onClick={() => setYear(y)} className={`rounded-full border px-2.5 py-0.5 text-[11px] font-semibold ${y === year ? 'border-[var(--accent-border)] bg-[var(--accent-soft)] text-[var(--accent)]' : 'border-[var(--border)] text-[var(--text-2)]'}`}>{y}</button>
              ))}
            </div>
          )}
          {preview ? <img src={preview} alt={recapText(recap)} className="w-full rounded-xl border border-[var(--border)]" /> : <div className="aspect-[4/5] w-full animate-pulse rounded-xl bg-[var(--surface-2)]" />}
          <div className="mt-2.5 flex flex-wrap gap-1.5">
            <Button onClick={share}><Icon name="upload" className="h-3.5 w-3.5" /> Share</Button>
            <Button onClick={copy}><Icon name="copy" className="h-3.5 w-3.5" /> Copy picture</Button>
            <Button onClick={save}>Save</Button>
            <Button onClick={async () => { await navigator.clipboard.writeText(recapText(recap)); setState('text'); }}>Text</Button>
          </div>
          {state && (
            <p className="mt-2 text-[var(--good)]" role="status">
              {state === 'copied' ? 'Picture copied. Paste it into a chat or post.' : state === 'saved' ? `Saved as ${fileName}.` : state === 'shared' ? 'Shared.' : 'Text copied.'}
            </p>
          )}
          <p className="mt-2 text-[10px] text-[var(--text-3)]">Made from counts on this device: no emails, senders or links are in it.</p>
        </div>
      )}
    </div>
  );
}
