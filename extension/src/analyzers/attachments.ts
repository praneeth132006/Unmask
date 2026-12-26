import type { AttachmentContents, AttachmentInfo, Finding, LinkFlag, ParsedAttachment, Severity } from '../core/types';
import type { RawLink } from './content';
import { analyzeFile } from '../forensics';
import type { FileForensics } from '../forensics/types';
import { inspectContents } from './documents';

const EXECUTABLE = new Set(['exe', 'scr', 'com', 'pif', 'bat', 'cmd', 'js', 'jse', 'vbs', 'vbe', 'wsf', 'wsh', 'hta', 'ps1', 'psm1', 'msi', 'msp', 'jar', 'lnk', 'cpl', 'reg', 'appx', 'msix', 'apk', 'dll', 'app', 'command', 'scf', 'url', 'inf', 'xll', 'chm', 'settingcontent-ms', 'library-ms', 'search-ms', 'searchconnector-ms', 'appinstaller', 'msc', 'diagcab', 'theme', 'themepack', 'gadget', 'application', 'appref-ms', 'website', 'desktop', 'iqy', 'slk', 'udl', 'rdp', 'py', 'pyw', 'sh', 'ws', 'sct', 'wsc', 'mst', 'ps1xml']);
/** Why a less familiar file type is dangerous. */
const WHY: Record<string, string> = {
  rdp: 'connects your computer to someone else’s, sharing your files and clipboard',
  iqy: 'makes Excel download and run content from the internet',
  slk: 'opens in Excel and can run commands',
  'library-ms': 'opens a folder on someone else’s server',
  'search-ms': 'opens a folder on someone else’s server',
  'searchconnector-ms': 'opens a folder on someone else’s server',
  appinstaller: 'installs a program from the internet',
  theme: 'can send your Windows password to a server',
};
const DISK_IMAGE = new Set(['iso', 'img', 'vhd', 'vhdx', 'dmg', 'wim', 'udf']);
const HTML_LIKE = new Set(['html', 'htm', 'shtml', 'xhtml', 'svg', 'svgz', 'mht', 'mhtml', 'xht']);
const MACRO_OFFICE = new Set(['docm', 'dotm', 'xlsm', 'xltm', 'xlsb', 'xlam', 'pptm', 'potm', 'ppam', 'one', 'onepkg']);
const ODD_ARCHIVE = new Set(['ace', 'arj', 'uue', 'uu', 'r00', 'r01', 'z', 'lz', 'lzh']);
const ARCHIVE = new Set(['zip', 'rar', '7z', 'gz', 'tgz', 'tar', 'ace', 'cab', 'arj', 'lzh', 'bz2', 'xz', 'uue', 'uu', 'r00', 'r01', 'z', 'lz', 'zst']);
const DOCUMENT = new Set(['pdf', 'doc', 'docx', 'xls', 'xlsx', 'ppt', 'pptx', 'txt', 'rtf', 'jpg', 'jpeg', 'png', 'csv', 'odt']);

/** Extension → MIME types we'd expect, to catch "invoice.pdf" that is really HTML. */
const EXPECTED_MIME: Record<string, RegExp> = {
  pdf: /pdf|octet-stream/,
  docx: /officedocument|msword|octet-stream|zip/,
  xlsx: /officedocument|ms-excel|octet-stream|zip/,
  jpg: /image|octet-stream/,
  jpeg: /image|octet-stream/,
  png: /image|octet-stream/,
  txt: /text\/plain|octet-stream/,
};

const BIDI_CONTROL = /[‪-‮⁦-⁩‎‏]/;

export async function sha256Hex(bytes: Uint8Array): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', bytes as BufferSource);
  return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, '0')).join('');
}

function extensionOf(filename: string): string {
  const clean = filename.replace(BIDI_CONTROL, '').trim().toLowerCase();
  const dot = clean.lastIndexOf('.');
  return dot >= 0 ? clean.slice(dot + 1) : '';
}

/** ZIP local file headers carry an "encrypted" bit; password-protected archives hide their contents from scanners. */
export function isEncryptedZip(bytes: Uint8Array): boolean {
  if (bytes.length < 30 || bytes[0] !== 0x50 || bytes[1] !== 0x4b || bytes[2] !== 0x03 || bytes[3] !== 0x04) return false;
  return (bytes[6]! & 0x01) === 0x01;
}

function latin1(bytes: Uint8Array, max = 2_000_000): string {
  let s = '';
  const end = Math.min(bytes.length, max);
  for (let i = 0; i < end; i += 8192) s += String.fromCharCode(...bytes.subarray(i, Math.min(i + 8192, end)));
  return s;
}

function f(id: string, severity: Severity, label: string): LinkFlag {
  return { id, severity, label };
}

export async function inspectAttachment(a: ParsedAttachment, lookInside = true): Promise<AttachmentInfo> {
  const ext = extensionOf(a.filename);
  const flags: LinkFlag[] = [];
  const inline = a.related || (a.disposition === 'inline' && a.mimeType.startsWith('image/'));

  if (BIDI_CONTROL.test(a.filename)) {
    flags.push(f('bidi', 'critical', 'File name uses hidden right-to-left characters to fake its extension'));
  }
  if (EXECUTABLE.has(ext)) flags.push(f('executable', 'critical', WHY[ext] ? `.${ext} ${WHY[ext]}` : `.${ext} files can run programs on your computer`));
  else if (DISK_IMAGE.has(ext)) flags.push(f('disk-image', 'high', `.${ext} disk images are used to smuggle malware past filters`));
  else if (HTML_LIKE.has(ext)) flags.push(f('html', 'high', `.${ext} attachments often open a fake login page in your browser`));
  else if (MACRO_OFFICE.has(ext)) flags.push(f('macro', 'high', `.${ext} files can contain macros or embedded scripts`));
  else if (ODD_ARCHIVE.has(ext)) flags.push(f('odd-archive', 'high', `.${ext} archive: an old format almost nobody uses, except to slip programs past virus scanners`));
  else if (ARCHIVE.has(ext)) flags.push(f('archive', 'low', `.${ext} archive: contents could not be checked`));

  // Double extension: "Invoice.pdf.html", "photo.jpg.exe"
  const parts = a.filename.toLowerCase().split('.');
  if (parts.length >= 3 && DOCUMENT.has(parts[parts.length - 2]!) && !DOCUMENT.has(ext)) {
    flags.push(f('double-extension', 'high', `Looks like a .${parts[parts.length - 2]} but is really a .${ext}`));
  }

  const expected = EXPECTED_MIME[ext];
  if (expected && !expected.test(a.mimeType)) {
    flags.push(f('mime-mismatch', 'medium', `Named .${ext} but its content type is ${a.mimeType}`));
  }

  if (ARCHIVE.has(ext) && isEncryptedZip(a.content)) {
    flags.push(f('encrypted-archive', 'high', 'Password-protected archive: hides its contents from virus scanners'));
  }


  if (HTML_LIKE.has(ext) || a.mimeType.includes('html') || a.mimeType.includes('svg')) {
    const body = latin1(a.content).toLowerCase();
    if (body.includes('type="password"') || body.includes("type='password'") || body.includes('type=password')) {
      flags.push(f('html-credential', 'critical', 'Attachment contains a password form'));
    }
    if (/\b(atob|unescape|eval)\s*\(|fromcharcode|document\.write\s*\(/.test(body)) {
      flags.push(f('html-obfuscated', 'high', 'Attachment contains obfuscated JavaScript'));
    }
  }

  // Inline images are body decoration; everything else gets looked inside.
  const deep = inline || !lookInside ? null : await inspectContents(a.content, ext, a.mimeType);
  if (deep) for (const fl of deep.flags) if (!flags.some((x) => x.id === fl.id)) flags.push(fl);
  // Unmask did read inside this archive, so "contents could not be checked" no longer applies.
  if (deep?.contents.kind === 'archive' && deep.contents.files.length) flags.splice(0, flags.length, ...flags.filter((x) => x.id !== 'archive'));
  if (deep?.contents.kind === 'archive' && deep.contents.files.some((x) => x.encrypted) && !flags.some((x) => x.id === 'encrypted-archive')) {
    flags.push(f('encrypted-archive', 'high', 'Password-protected archive: hides its contents from virus scanners'));
  }

  // Deep, local-only analysis: structure, hidden code, every link, and fingerprints for lookups.
  let forensics: FileForensics | undefined;
  if (!inline && lookInside) {
    try {
      forensics = await analyzeFile(a.content, a.filename);
    } catch {
      forensics = undefined;
    }
  }
  const contents = mergeContents(deep?.contents, forensics);
  if (forensics) mergeAnomalyFlags(flags, forensics);

  return {
    filename: a.filename,
    mimeType: a.mimeType,
    size: a.size,
    sha256: forensics?.hashes.sha256 ?? (await sha256Hex(a.content)),
    extension: ext,
    inline,
    flags,
    contents,
    forensics,
  };
}

const SEV_RANK: Record<Severity, number> = { good: 0, info: 1, low: 2, medium: 3, high: 4, critical: 5 };

/** Findings from the deep analysis join the quick checks; a repeated id keeps the more severe wording. */
function mergeAnomalyFlags(flags: LinkFlag[], forensics: FileForensics): void {
  for (const an of forensics.anomalies) {
    if (SEV_RANK[an.severity] < SEV_RANK.low) continue;
    const existing = flags.findIndex((x) => x.id === an.id);
    if (existing < 0) flags.push(f(an.id, an.severity, an.title));
    else if (SEV_RANK[an.severity] > SEV_RANK[flags[existing]!.severity]) flags[existing] = f(an.id, an.severity, an.title);
  }
}

const KIND_OF: Partial<Record<FileForensics['kind'], AttachmentContents['kind']>> = { pdf: 'pdf', ooxml: 'office', ole: 'office', rtf: 'office', zip: 'archive', html: 'html' };

function mergeContents(base: AttachmentContents | undefined, forensics: FileForensics | undefined): AttachmentContents | undefined {
  if (!forensics) return base;
  const kind = base?.kind ?? KIND_OF[forensics.kind];
  if (!kind) return base;
  const links = [...new Set([...(base?.links ?? []), ...forensics.links.map((l) => l.url)])].slice(0, 300);
  const macros = base?.macros || !!(forensics.ooxml?.macros.present || forensics.ole?.macros.present);
  return { kind, links, files: base?.files ?? [], macros };
}

const POINTS: Record<Severity, number> = { good: 0, info: 0, low: 4, medium: 10, high: 22, critical: 35 };

const MAX_FILES = 50;
const MAX_FILE_TIME_MS = 4000;

export async function analyzeAttachments(list: ParsedAttachment[]): Promise<{ attachments: AttachmentInfo[]; findings: Finding[]; links: RawLink[]; unchecked: string[] }> {
  const attachments: AttachmentInfo[] = [];
  const unchecked: string[] = [];
  const started = Date.now();
  // One at a time, with a shared time limit, so a pile of crafted files can't hold things up.
  for (const [i, a] of list.entries()) {
    if (i >= MAX_FILES || Date.now() - started > MAX_FILE_TIME_MS) {
      unchecked.push(`${list.length - i} attached ${list.length - i === 1 ? 'file wasn’t' : 'files weren’t'} looked inside: ${i >= MAX_FILES ? 'there are too many' : 'the others took too long'}.`);
      attachments.push(...(await Promise.all(list.slice(i).map((rest) => inspectAttachment(rest, false)))));
      break;
    }
    attachments.push(await inspectAttachment(a));
  }
  // Links inside files go through the same checks as links in the body.
  const links: RawLink[] = attachments.flatMap((att) => (att.contents?.links ?? []).map((href) => ({ href, text: '', source: 'attachment' as const, origin: att.filename })));
  const findings: Finding[] = [];
  for (const att of attachments) {
    if (!att.flags.length) continue;
    // The worst flag sets the weight; each extra flag adds a little.
    const order: Severity[] = ['critical', 'high', 'medium', 'low'];
    const worst = order.find((s) => att.flags.some((fl) => fl.severity === s)) ?? 'low';
    findings.push({
      id: `attachment-${att.sha256.slice(0, 12)}`,
      category: 'attachments',
      severity: worst,
      points: Math.min(POINTS[worst] + (att.flags.length - 1) * 4, 45),
      title: `Risky attachment: ${att.filename}`,
      target: { kind: 'attachment', sha256: att.sha256 },
      detail: att.flags.map((fl) => fl.label).join('; '),
    });
  }
  return { attachments, findings, links, unchecked };
}
