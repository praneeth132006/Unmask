/** The command line and the Gmail add-on read HTML with another parser than the browser; both must reach the same answer. */
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { analyzeRawEmail } from '../src/core/analyze';
import { WholePageParser } from '../src/lib/domShim';

const root = join(__dirname, 'fixtures');
const files = (dir: string): string[] => readdirSync(dir).flatMap((f) => { const p = join(dir, f); return statSync(p).isDirectory() ? files(p) : p.endsWith('.eml') ? [p] : []; });

it('gives every sample the same verdict with both HTML parsers', async () => {
  const browserParser = globalThis.DOMParser;
  const raw = files(root).map((f) => [f.slice(root.length), readFileSync(f)] as const);
  const bare = 'From: a@b.example\r\nSubject: Hi\r\nContent-Type: text/html\r\n\r\n<p>Your account will be suspended within 24 hours. Verify your password now.</p>';
  const all = [...raw, ['no body tag', Buffer.from(bare)] as const];
  const run = async () => { const out: Record<string, string> = {}; for (const [name, b] of all) { const r = await analyzeRawEmail(b); out[name] = `${r.verdict} ${r.score}`; } return out; };
  const inBrowser = await run();
  try {
    globalThis.DOMParser = WholePageParser as never;
    expect(await run()).toEqual(inBrowser);
  } finally {
    globalThis.DOMParser = browserParser;
  }
}, 60_000);
