#!/usr/bin/env node
// Scam radar review, run by a maintainer. Reports from strangers never publish anything by themselves.
//
//   node scripts/radar-approve.mjs                  list reported fingerprints, most reported first
//   node scripts/radar-approve.mjs evil.top 41      approve what issue 41 reported that is the website or sender evil.top
//   node scripts/radar-approve.mjs --remove evil.top
//
// Approving needs the name of the scam's website, so a code is only ever published by somebody who knows what it
// stands for. The codes are copied into site/radar-approved.json; editing the issue later changes nothing.
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const file = join(root, 'site', 'radar-approved.json');
const tmp = mkdtempSync(join(tmpdir(), 'unmask-radar-'));
const load = async (entry) => {
  const to = join(tmp, `${entry.split('/').pop()}.mjs`);
  execFileSync(join(root, 'extension', 'node_modules', '.bin', 'esbuild'), [join(root, entry), '--bundle', '--format=esm', '--platform=node', `--outfile=${to}`, '--log-level=warning']);
  return import(to);
};
const { tallyReports } = await load('extension/src/report/radarFeed.ts');
const { radarHash, widelyUsedHashes } = await load('extension/src/analyzers/radar.ts');
rmSync(tmp, { recursive: true, force: true });

const approved = JSON.parse(readFileSync(file, 'utf8'));
const save = (list) => writeFileSync(file, `${JSON.stringify(list, null, 2)}\n`);
const args = process.argv.slice(2);

if (args[0] === '--remove') {
  const codes = await Promise.all(['d', 'f'].map((t) => radarHash(t, args[1].toLowerCase())));
  const left = approved.filter((e) => !codes.includes(e.h));
  save(left);
  console.log(`Removed ${approved.length - left.length}. Commit site/radar-approved.json to publish.`);
  process.exit(0);
}

const repo = process.env.GITHUB_REPOSITORY || 'praneeth132006/Unmask';
const headers = { accept: 'application/vnd.github+json', 'user-agent': 'unmask-radar', ...(process.env.GITHUB_TOKEN ? { authorization: `Bearer ${process.env.GITHUB_TOKEN}` } : {}) };
const issues = [];
for (let page = 1; page <= 20; page++) {
  const res = await fetch(`https://api.github.com/repos/${repo}/issues?state=all&labels=radar&per_page=100&page=${page}`, { headers });
  if (!res.ok) throw new Error(`GitHub API ${res.status}`);
  const list = await res.json();
  for (const i of list) issues.push({ number: i.number, user: i.user?.login ?? '', createdAt: i.created_at, title: i.title, body: i.body ?? '', labels: i.labels.map((l) => l.name ?? l) });
  if (list.length < 100) break;
}
const done = new Set(approved.map((e) => e.h));
const candidates = tallyReports(issues).filter((c) => !done.has(c.h)).sort((a, b) => b.reports - a.reports);

if (!args.length) {
  for (const c of candidates) console.log(`${c.h}  ${c.reports} reporter(s)  first ${c.firstSeen.slice(0, 10)}  ${c.brand ?? ''}  issues ${c.issues.join(', ')}`);
  console.log(`${candidates.length} waiting. Find out the website, check it, then: node scripts/radar-approve.mjs <website> <issue>`);
  process.exit(0);
}
const [domain, issue] = [args[0].toLowerCase(), Number(args[1])];
const never = await widelyUsedHashes();
const add = [];
for (const t of ['d', 'f']) {
  const h = await radarHash(t, domain);
  const c = candidates.find((x) => x.h === h && x.issues.includes(issue));
  if (c && never.has(h)) { console.error(`${domain} is a widely used service, so it can't be listed.`); process.exit(1); }
  if (c) add.push({ h, reports: c.reports, firstSeen: c.firstSeen, ...(c.brand ? { brand: c.brand } : {}) });
}
if (!add.length) { console.error(`Issue ${issue} has no waiting fingerprint for ${domain}.`); process.exit(1); }
save([...approved, ...add]);
console.log(`Approved ${add.length} for ${domain}. Commit site/radar-approved.json to publish.`);
