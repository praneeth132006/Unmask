/**
 * The Outlook add-in's task pane: reads the open message through Office.js
 * (headers and body, never sent anywhere) and runs Unmask's engine on it.
 */
import { analyzeRawEmail } from '../extension/src/core/analyze';
import { plainSummary } from '../extension/src/core/plain';
import { isNotChecked, verdictLabel } from '../extension/src/core/facts';
import { scoreBreakdown } from '../extension/src/core/breakdown';

declare const Office: any;
const esc = (s: string) => s.replace(/[&<>"]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' })[c]!);
const call = <T,>(fn: (cb: (r: { status: string; value: T; error?: { message: string } }) => void) => void) =>
  new Promise<T>((res, rej) => fn((r) => (r.status === 'succeeded' ? res(r.value) : rej(new Error(r.error?.message ?? 'Outlook did not answer')))));

interface Attachment { name: string; contentType?: string; isInline?: boolean; attachmentType?: string }

/** Each file as an empty part with its real name, so "Invoice.pdf.exe" is caught without opening anything. */
function fileParts(files: Attachment[]): string {
  const clean = (v: string) => v.replace(/[\r\n"]/g, ' ');
  return files.map((f) => `--unmask\r\nContent-Type: ${/^[\w.+-]+\/[\w.+-]+$/.test(f.contentType ?? '') ? f.contentType : 'application/octet-stream'}; name="${clean(f.name)}"\r\nContent-Disposition: attachment; filename="${clean(f.name)}"\r\n\r\n\r\n`).join('');
}

/** Switching emails starts a new check; an older one that finishes later must not show its answer on the new email. */
let latest = 0;

async function check(out: HTMLElement) {
  const run = ++latest;
  const item = Office.context.mailbox.item;
  delete out.dataset.verdict;
  if (!item) { out.innerHTML = '<p>Open an email to check it.</p>'; return; }
  out.innerHTML = '<p class="dom-wait">Checking this email on your device…</p>';
  const headers = item.getAllInternetHeadersAsync ? await call<string>((cb) => item.getAllInternetHeadersAsync(cb)).catch(() => '') : '';
  const html = await call<string>((cb) => item.body.getAsync(Office.CoercionType.Html, cb));
  const files = ((item.attachments ?? []) as Attachment[]).filter((a) => !a.isInline);
  const head = headers.trim() || [`From: ${item.from?.displayName ?? ''} <${item.from?.emailAddress ?? ''}>`, `Subject: ${item.subject ?? ''}`].join('\r\n');
  const stripped = head.split(/\r?\n(?=\S)/).filter((h) => !/^(content-type|content-transfer-encoding|mime-version):/i.test(h)).join('\r\n');
  const raw = `${stripped}\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary="unmask"\r\n\r\n--unmask\r\nContent-Type: text/html; charset=utf-8\r\n\r\n${html}\r\n${fileParts(files)}--unmask--\r\n`;
  const r = await analyzeRawEmail(raw);
  if (run !== latest) return;
  const s = plainSummary(r);
  const b = scoreBreakdown(r);
  const from = r.email.from;
  const sites = [...new Set(r.links.map((l) => l.domain).filter(Boolean))];
  const notes = [
    ...(files.length ? [`${files.length === 1 ? '1 file' : `${files.length} files`} not opened, only ${files.length === 1 ? 'its name was' : 'their names were'} checked: ${files.slice(0, 3).map((f) => f.name).join(', ')}.`] : []),
    ...(headers ? [] : ['Outlook didn’t share this email’s headers, so it can’t be proven who sent it.']),
    ...(r.unchecked ?? []),
  ];
  const [box, host] = from ? [from.address.slice(0, from.address.lastIndexOf('@') + 1), from.address.slice(from.address.lastIndexOf('@') + 1)] : ['', ''];
  out.dataset.verdict = isNotChecked(r) ? 'unchecked' : r.verdict;
  out.innerHTML = `<div class="demo-head">${isNotChecked(r) ? '' : `<div class="demo-ring" style="--p:${r.score}"><span>${r.score}</span></div>`}<div><p class="demo-verdict">${esc(verdictLabel(r))}</p><p class="demo-headline">${esc(s.headline)}</p></div></div>
    ${notes.length ? `<ul class="ol-notes">${notes.map((n) => `<li>${esc(n)}</li>`).join('')}</ul>` : ''}
    <dl class="ol-facts"><div><dt>From</dt><dd>${from ? `${esc(from.name)} &lt;${esc(box)}<strong>${esc(host)}</strong>&gt;` : 'No sender address'}</dd></div>${sites.length ? `<div><dt>Links go to</dt><dd>${sites.slice(0, 3).map((d) => `<strong>${esc(d)}</strong>`).join(', ')}${sites.length > 3 ? ` and ${sites.length - 3} more` : ''}</dd></div>` : ''}</dl>
    ${s.reasons.length ? `<ul class="demo-reasons">${s.reasons.map((x) => `<li>${esc(x)}</li>`).join('')}</ul>` : ''}
    <p class="demo-action">${esc(s.action)}${r.verdict === 'clear' ? '' : ' Then use Outlook’s own Report button.'}</p>
    ${b.raised.length ? `<details class="demo-why"><summary>Why the score is ${r.score}</summary><ul>${b.raised.map((p) => `<li><span>${esc(p.title)}</span><b class="up">+${p.points}</b></li>`).join('')}</ul></details>` : ''}
    <p class="demo-note">Checked on your device. Nothing was sent anywhere.</p>`;
}

const out = document.querySelector<HTMLElement>('[data-outlook-result]')!;
const problem = (text: string) => { out.innerHTML = `<p class="dom-err">${esc(text)}</p>`; };
// Microsoft's script is loaded from their server; some company networks block it.
const slow = setTimeout(() => problem('Unmask couldn’t start, so this email wasn’t checked. Your network may block appsforoffice.microsoft.com. Ask your IT team.'), 10_000);
if (typeof Office !== 'undefined') Office.onReady(() => {
  clearTimeout(slow);
  const run = () => { const mine = latest + 1; void check(out).catch(() => { if (mine === latest) problem('Outlook didn’t hand over this email, so it wasn’t checked. Close it, open it again and retry.'); }); };
  run();
  Office.context.mailbox.addHandlerAsync?.(Office.EventType.ItemChanged, run);
});
