import { browser } from 'wxt/browser';
import { analyzeRawEmail } from '../core/analyze';
import type { Report } from '../core/types';
import type { AnalyzeExtras } from './gmailProtect';
import type { AnalyzeRequest, AnalyzeResponse } from './messages';
import { ensureHtmlParsing } from './htmlParsing';
import { decodeImageInBrowser } from './imageDecode';

/**
 * Analyzes in the content script when the page allows HTML parsing, and
 * otherwise in an extension-owned page via the background worker.
 */
export async function analyzeInPage(raw: string, extras: AnalyzeExtras = {}): Promise<Report> {
  const canParse = ensureHtmlParsing();
  if (canParse && !isHeavy(raw)) return analyzeRawEmail(raw, { ...extras, decodeImage: decodeImageInBrowser });
  const res = await analyzeOffPage(raw, extras);
  if (res?.ok) return res.report;
  if (canParse && !res) return analyzeRawEmail(raw, { ...extras, decodeImage: decodeImageInBrowser });
  throw new Error(res?.error ?? 'Unmask could not analyze this email here.');
}

/** Attached files and very long emails take real work, so they are checked away from the mail page, which stays usable. */
export function isHeavy(raw: string): boolean {
  return raw.length > 200_000 || /^content-disposition:\s*attachment|^content-type:\s*(?:application|message)\//im.test(raw);
}

const OFF_PAGE_TIMEOUT_MS = 20_000;

/** Null when there is nowhere else to run it (the message was never answered). */
async function analyzeOffPage(raw: string, extras: AnalyzeExtras): Promise<AnalyzeResponse | null> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  const tooSlow = new Promise<AnalyzeResponse>((resolve) => {
    timer = setTimeout(() => resolve({ ok: false, error: 'This email took too long to check.' }), OFF_PAGE_TIMEOUT_MS);
  });
  try {
    const answer = browser.runtime.sendMessage({ type: 'unmask:analyze', raw, ...extras } satisfies AnalyzeRequest) as Promise<AnalyzeResponse | undefined>;
    return (await Promise.race([answer, tooSlow])) ?? null;
  } catch {
    return null;
  } finally {
    clearTimeout(timer);
  }
}
