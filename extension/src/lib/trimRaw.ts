/**
 * Shortens the attached files inside a raw email, for places that can't open files or can't hold a big email (the Gmail
 * add-on). Every header, file name and word of text stays, so scam text after a large attachment is still read.
 */
const KEEP = 4096;

export function trimFiles(raw: string): { raw: string; files: string[] } {
  const bounds = [...raw.matchAll(/boundary\s*=\s*(?:"([^"\r\n]+)"|([^\s;"]+))/gi)].map((m) => `--${m[1] ?? m[2]}`);
  if (!bounds.length) return { raw, files: [] };
  const isBound = (line: string) => line.startsWith('--') && bounds.some((b) => line.startsWith(b));
  const out: string[] = [], files: string[] = [];
  let at = 0, head: string[] | null = null, cut = false, kept = 0;
  while (at < raw.length) {
    let end = raw.indexOf('\n', at);
    end = end < 0 ? raw.length : end + 1;
    const line = raw.slice(at, end);
    at = end;
    if (isBound(line)) { head = []; cut = false; kept = 0; out.push(line); continue; }
    if (head) {
      out.push(line);
      if (line.trim()) { head.push(line); continue; }
      const h = head.join('').replace(/\r?\n[ \t]+/g, ' ');
      head = null;
      const type = h.match(/^content-type:\s*([^\s;]+)/im)?.[1]?.toLowerCase() ?? 'text/plain';
      cut = /^content-transfer-encoding:\s*base64/im.test(h) && !/^(text|message|multipart)\//.test(type);
      if (cut) { const name = h.match(/(?:file)?name\*?\s*=\s*(?:"([^"]+)"|([^\s;]+))/i); if (name) files.push(name[1] ?? name[2]!); }
      continue;
    }
    if (cut) { if (kept < KEEP) { out.push(line); kept += line.length; } continue; }
    out.push(line);
  }
  return { raw: out.join(''), files };
}
