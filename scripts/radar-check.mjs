// Prints how many valid Scam radar fingerprints the issue body in $BODY holds (0 when it isn't a report).
// Same rules as extension/src/report/radarFeed.ts, which decides what is published.
const m = (process.env.BODY ?? '').match(/```radar\s*\n([\s\S]{1,4000}?)\n```/);
let n = 0;
try {
  const j = m ? JSON.parse(m[1]) : null;
  if (j?.v === 1 && Array.isArray(j.h)) n = new Set(j.h.filter((x) => typeof x === 'string' && /^[dfasb]:[0-9a-f]{16}$/.test(x))).size;
} catch {
  n = 0;
}
console.log(Math.min(n, 16));
