/** The engine for the Gmail add-on, exposed as a global (Apps Script has no modules). */
import './shims';
import '../../extension/src/lib/domShim';
import { trimFiles } from '../../extension/src/lib/trimRaw';
import { analyzeRawEmail } from '../../extension/src/core/analyze';
import { plainSummary } from '../../extension/src/core/plain';
import { isNotChecked, verdictLabel } from '../../extension/src/core/facts';
import { scoreBreakdown } from '../../extension/src/core/breakdown';
import { lessonFor, LESSONS_URL } from '../../extension/src/core/lessons';

/** Apps Script stops a card after 30 seconds, so a bigger message is read only this far. */
const MAX_TEXT = 4 * 1024 * 1024;

export interface AddonResult {
  verdict: 'clear' | 'suspicious' | 'high' | 'unchecked';
  label: string;
  score: number;
  headline: string;
  reasons: string[];
  action: string;
  /** What wasn't looked at. */
  notes: string[];
  flags: { title: string; detail: string; points: number; lesson: string | null }[];
}

export async function check(raw: string): Promise<AddonResult> {
  const { raw: short, files } = trimFiles(raw);
  const cut = short.length > MAX_TEXT;
  const r = await analyzeRawEmail(cut ? short.slice(0, MAX_TEXT) : short);
  const s = plainSummary(r);
  const notes = [...(r.unchecked ?? [])];
  if (files.length) notes.push(`${files.length === 1 ? '1 file' : `${files.length} files`} listed, not opened: ${files.slice(0, 3).join(', ')}.`);
  if (cut) notes.push('This email is very long, so only the first part was checked.');
  const b = scoreBreakdown(r);
  return {
    // Part of an email can prove it bad, never that nothing is wrong with it.
    verdict: isNotChecked(r) || (cut && r.verdict === 'clear') ? 'unchecked' : r.verdict,
    label: cut && r.verdict === 'clear' ? 'Only partly checked' : verdictLabel(r),
    score: r.score,
    headline: s.headline,
    reasons: s.reasons,
    action: s.action,
    notes,
    flags: b.raised.slice(0, 8).map((p) => {
      const f = r.findings.find((x) => x.id === p.id);
      const l = lessonFor(p.id);
      return { title: p.title, detail: f?.detail ?? '', points: p.points, lesson: l ? `${LESSONS_URL}#${l.id}` : null };
    }),
  };
}
