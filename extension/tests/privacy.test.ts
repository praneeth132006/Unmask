import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { analyzeRawEmail } from '../src/core/analyze';
import { checkName, feedbackText } from '../src/lib/feedback';
import { redactReport } from '../src/report/redact';
import { buildReportFile } from '../src/report';
import { buildJsonReport } from '../src/lib/reporting';
import { buildSafeSrcDoc } from '../src/ui/safeHtml';

const root = join(__dirname, '../..');
const files = (dir: string): string[] => readdirSync(dir).flatMap((f) => { const p = join(dir, f); return statSync(p).isDirectory() ? files(p) : /\.tsx?$/.test(p) ? [p] : []; });

it('every outside service the code talks to is named in the privacy policy', () => {
  const policy = readFileSync(join(root, 'PRIVACY.md'), 'utf8');
  const hosts = new Set<string>();
  for (const f of [...files(join(root, 'extension/src/integrations')), join(root, 'extension/src/lib/radarStore.ts'), join(root, 'extension/src/lib/domainPosture.ts')]) {
    let text = '';
    try { text = readFileSync(f, 'utf8'); } catch { continue; }
    for (const m of text.replace(/^\s*(?:\*|\/\/).*$/gm, '').matchAll(/['"`]https:\/\/([a-z0-9.-]+\.[a-z]+)/g)) hosts.add(m[1]!);
  }
  expect(hosts.size).toBeGreaterThan(6);
  const known: Record<string, string> = { 'www.virustotal.com': 'VirusTotal', 'urlscan.io': 'urlscan.io', 'docs.google.com': 'docs.google.com' };
  expect([...hosts].filter((h) => !['bazaar.abuse.ch', 'urlhaus.abuse.ch', 'phishtank.org'].includes(h) /* result pages the user opens */ && !policy.includes(known[h] ?? h))).toEqual([]);
});

it('no page promises that nothing is ever sent', () => {
  for (const f of ['extension/src/ui/Welcome.tsx', 'docs/USER_GUIDE.md', 'site/index.html', 'GOVERNANCE.md']) {
    const t = readFileSync(join(root, f), 'utf8');
    expect(t, f).not.toMatch(/on your computer\. Nothing is sent anywhere|only while the panel is open|Online checks are opt-in|Outside services only on a click/);
  }
});

it('feedback never carries a domain or file name from the email', async () => {
  expect(checkName('dkim-verify-fail-secret.example')).toBe('dkim-verify-fail-*');
  expect(checkName('clickfix-attachment-Salary Ann.html')).toBe('clickfix-attachment-*');
  expect(checkName('something-new-secret.example')).toBe('other');
  expect(checkName('spf-fail')).toBe('spf-fail');
  const r = await analyzeRawEmail('From: a@b.example\r\nSubject: x\r\n\r\nhi');
  r.findings.push({ id: 'dmarc-none-b.example', category: 'sender', severity: 'low', points: 4, title: '' });
  expect(feedbackText(r, { mistake: 'missed', includeDomain: false, version: '1' }).why).not.toContain('b.example');
});

it('a shared report hides the recipient and personal link codes', async () => {
  const me = 'ann.lee@corp.example';
  const raw = ['Delivered-To: ann.private@home.example', `Received: from x by y for <${me}>; Fri, 25 Dec 2026 10:00:00 +0000`, 'From: Bad <bad@paypa1-secure.top>', `To: Ann Lee <${me}>`, 'Subject: Hello Ann Lee', 'Content-Type: text/html', '', `<p>Dear ${me}</p><a href="https://paypa1-secure.top/x?token=SECRETCODE123&e=${btoa(me)}&u=${encodeURIComponent(me)}">go</a>`].join('\r\n');
  const report = redactReport(await analyzeRawEmail(raw));
  const out = [JSON.stringify(buildJsonReport(report, '1'))];
  for (const f of ['html', 'stix'] as const) out.push(String((await buildReportFile(report, f, { version: '1' })).data));
  for (const t of out) {
    for (const secret of [me, 'ann.private', 'Ann Lee', 'SECRETCODE123', btoa(me).slice(0, 20), encodeURIComponent(me)]) expect(t).not.toContain(secret);
    expect(t).toMatch(/paypa1-secure(\.|\[\.\])top/);
  }
});

describe('the safe view makes no requests', () => {
  const show = (html: string, remoteImages = false) => buildSafeSrcDoc(html, { reveal: false, remoteImages, attachments: [] });
  it.each([
    '<div><template shadowrootmode="open"><link rel="preconnect" href="https://evil.test"><a href="https://evil.test">x</a></template></div>',
    '<svg xmlns:xlink="http://www.w3.org/1999/xlink"><a xlink:href="https://evil.test"><text>x</text></a></svg>',
    '<svg><a><set attributeName="href" to="https://evil.test"/><text>x</text></a></svg>',
    '<video poster="https://evil.test/x"></video><table background="https://evil.test/x"></table>',
  ])('%s', (html) => {
    // The real address may be shown as text in the tooltip, but not in anything that loads or opens.
    expect(show(html, true).replace(/title="Real destination: [^"]*"/g, '')).not.toContain('evil.test');
  });
  it('allows only plain pictures when images are turned on', () => {
    const out = show('<style>.a{background:url(https://evil.test/a)} @import "https://evil.test/b";</style><p style="background:u\\72l(https://evil.test/c)"></p><picture><source srcset="https://evil.test/d"><img src="https://ok.test/e" srcset="https://evil.test/f"></picture>', true);
    expect(out).not.toContain('evil.test');
    expect(out).toContain('https://ok.test/e');
  });
});
