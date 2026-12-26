// Runs the built command line (node cli/build.mjs first) on real files: verdicts, encodings, exit codes, bad options.
import { execFile } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('..', import.meta.url));
const bin = join(root, 'cli/dist/unmask.mjs');
const run = (args, input) => new Promise((done) => {
  const p = execFile(process.execPath, [bin, ...args], { encoding: 'buffer', maxBuffer: 1 << 26 }, (e, out, err) => done({ code: e ? e.code : 0, out, text: out.toString(), err: err.toString() }));
  p.stdin.end(input);
});
let failed = 0;
const ok = (name, pass, got = '') => { if (!pass) failed++; console.log(`${pass ? 'PASS' : 'FAIL'}  ${name}${pass ? '' : `\n      got: ${String(got).slice(0, 300)}`}`); };

const bad = join(root, 'extension/tests/fixtures/phishing-paypal.eml'), good = join(root, 'extension/tests/fixtures/legit-newsletter.eml');
const tmp = mkdtempSync(join(tmpdir(), 'unmask-cli-'));
try {
  const utf8 = Buffer.from('From: Zoë <zoe@example.org>\r\nSubject: Hi\r\nContent-Type: text/html; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\n<p>Café für Zoë, 5 €</p>');
  writeFileSync(join(tmp, 'a.eml'), utf8); writeFileSync(join(tmp, 'b.eml'), readFileSync(bad)); writeFileSync(join(tmp, 'notes.txt'), 'x');
  const [high, clear, folder, missing, typo, badLevel, proto, csv, eight, stix, html, help] = await Promise.all([
    run(['check', bad, '--json', '--fail-on', 'high']), run(['check', good]), run(['check', tmp, '--json']), run(['check', join(tmp, 'none.eml'), bad, '--json']),
    run(['check', bad, '--fail-onn', 'high']), run(['check', bad, '--fail-on', 'hihg']), run(['check', bad, '--fail-on', 'toString']), run(['check', bad, '--format', 'csv']),
    run(['check', '-', '--json'], utf8), run(['report', bad, '-f', 'stix', '-o', '-', '--case', 'C-7', '--tlp', 'green']), run(['report', bad, '-o', '-', '--analyst', 'Test Analyst']), run(['check', '--help']),
  ]);
  ok('a phishing email is high risk and reaches --fail-on', JSON.parse(high.text).verdict === 'high' && high.code === 1, high.text);
  ok('a newsletter is clear', clear.code === 0 && /no red flags|nothing/i.test(clear.text), clear.text);
  ok('a folder means its .eml files, with a summary on stderr', folder.text.trim().split('\n').length === 2 && /^2 emails/.test(folder.err), folder.err);
  ok('an unreadable file is reported and the rest still run', missing.text.trim().split('\n').map((l) => JSON.parse(l).verdict).join() === 'error,high' && missing.code === 3, missing.text);
  ok('a mistyped option stops with exit 2', typo.code === 2 && badLevel.code === 2 && proto.code === 2, `${typo.code} ${badLevel.code} ${proto.code}`);
  ok('CSV has a header and one row', csv.text.trim().split('\n').length === 2, csv.text);
  ok('accented letters and the hash survive', JSON.parse(eight.text).sha256 === createHash('sha256').update(utf8).digest('hex'), eight.text);
  ok('STIX to stdout is one JSON bundle', JSON.parse(stix.text).type === 'bundle', stix.err);
  ok('a report carries the hash and the analyst', html.text.includes(createHash('sha256').update(readFileSync(bad)).digest('hex')) && html.text.includes('Test Analyst'), html.err);
  ok('each command explains itself', help.code === 0 && help.text.includes('--recursive'), help.text);
} finally {
  rmSync(tmp, { recursive: true, force: true });
}
process.exit(failed ? 1 : 0);
