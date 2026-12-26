/**
 * "Is your domain spoofable?": reads a domain's public mail records (SPF,
 * DMARC, MX, DKIM at common selectors, MTA-STS, BIMI) and says, in plain
 * words, whether someone could send email that looks like it came from it.
 * The evaluation is pure; `lookupPosture` does the DNS-over-HTTPS queries.
 */
import { registrableDomain } from './domain';

export type Grade = 'protected' | 'partial' | 'spoofable';

export interface Check {
  id: 'spf' | 'dmarc' | 'mx' | 'dkim' | 'mta-sts' | 'bimi';
  label: string;
  status: 'good' | 'warn' | 'bad' | 'info';
  found: string | null;
  says: string;
  fix?: string;
}

export interface Posture {
  domain: string;
  grade: Grade;
  headline: string;
  checks: Check[];
}

export interface Records {
  txt: string[];
  dmarc: string[];
  mx: string[];
  dkimSelectors: string[];
  mtaSts: string[];
  bimi: string[];
  /** The record a redirect= ends at. */
  spfTarget?: string;
  /** DNS lookups SPF needs, includes followed. */
  spfLookups?: number;
  /** Set when the DMARC record was found at the parent domain. */
  dmarcFrom?: string;
}

export const DKIM_SELECTORS = ['google', 'selector1', 'selector2', 'default', 'k1', 'k2', 's1', 's2', 'mail', 'dkim', 'smtp', 'mxvault', 'zoho', 'protonmail'];

const tags = (rec: string) => Object.fromEntries(rec.split(';').map((p) => p.trim().split('=').map((x) => x.trim())).filter((kv) => kv.length === 2 && kv[0]).map(([k, v]) => [k!.toLowerCase(), v!]));

export function evaluate(domain: string, r: Records): Posture {
  const checks: Check[] = [];
  const spfs = r.txt.filter((t) => /^v=spf1(\s|$)/i.test(t));
  const spf = spfs[0] ?? null;
  const sendsMail = r.mx.length > 0;
  let q: string | null = null;

  if (spfs.length > 1) checks.push({ id: 'spf', label: 'SPF', status: 'bad', found: spfs.join(' | '), says: 'There are two SPF records. Receivers treat that as an error, so SPF protects nothing.', fix: 'Merge them into one record starting v=spf1.' });
  else if (!spf) checks.push({ id: 'spf', label: 'SPF', status: 'bad', found: null, says: 'No SPF record: nothing says which servers may send email for this domain.', fix: sendsMail ? 'Add a TXT record listing your mail provider, e.g. v=spf1 include:_spf.google.com -all' : 'This domain sends no mail. Add v=spf1 -all to say so.' });
  else {
    const term = (rec: string) => rec.split(/\s+/).find((t) => /^[-~?+]?all$/i.test(t));
    // redirect= hands the decision to another domain's record, but only when this one has no "all" of its own.
    const all = term(spf) ?? (r.spfTarget ? term(r.spfTarget) : undefined);
    const via = !term(spf) && r.spfTarget ? ' (through redirect=)' : '';
    q = all ? (/^[-~?+]/.test(all) ? all[0]! : '+') : null;
    if (q === '-') checks.push({ id: 'spf', label: 'SPF', status: 'good', found: spf, says: `SPF lists your senders and tells receivers to reject anyone else (-all)${via}.` });
    else if (q === '~') checks.push({ id: 'spf', label: 'SPF', status: 'warn', found: spf, says: `SPF ends in ~all (soft fail)${via}: other senders are only marked, not rejected. Fine when DMARC enforces.`, fix: 'Once DMARC is at quarantine or reject, ~all is fine; -all is stricter.' });
    else if (q === '+') checks.push({ id: 'spf', label: 'SPF', status: 'bad', found: spf, says: `SPF ends in +all${via}: it allows every server on the internet to send as you, and those fakes also pass DMARC.`, fix: 'Replace +all with ~all or -all today.' });
    else if (/\bredirect=/i.test(spf) && !r.spfTarget) checks.push({ id: 'spf', label: 'SPF', status: 'bad', found: spf, says: 'SPF points to another record (redirect=) that could not be found, so it protects nothing.', fix: 'Point redirect= at a domain that has an SPF record.' });
    else checks.push({ id: 'spf', label: 'SPF', status: 'bad', found: spf, says: 'SPF says nothing about servers it doesn’t list, so receivers treat them as neutral.', fix: 'End the record with ~all or -all.' });
    if ((r.spfLookups ?? 0) > 10) checks.push({ id: 'spf', label: 'SPF lookups', status: 'bad', found: 'more than 10 lookups', says: 'SPF needs more than 10 DNS lookups, the limit. Receivers treat that as an error, so SPF can fail for your real mail too.', fix: 'Remove unused includes or flatten the record.' });
  }

  const dmarcs = r.dmarc.filter((t) => /^v=DMARC1\s*(;|$)/i.test(t));
  const dmarc = dmarcs.length === 1 ? dmarcs[0]! : null;
  let policy: string | null = null, pct = 100, subOpen = false;
  if (dmarcs.length > 1) checks.push({ id: 'dmarc', label: 'DMARC', status: 'bad', found: dmarcs.join(' | '), says: 'There are two DMARC records. Receivers then ignore both, so nothing is blocked.', fix: 'Keep one record starting v=DMARC1.' });
  else if (!dmarc) checks.push({ id: 'dmarc', label: 'DMARC', status: 'bad', found: null, says: 'No DMARC record: receivers have no instruction to block email that fakes this domain.', fix: `Add a TXT record at _dmarc.${domain}: v=DMARC1; p=none; rua=mailto:dmarc@${domain} then move to p=quarantine and p=reject.` });
  else {
    const t = tags(dmarc);
    const main = (t.p ?? '').toLowerCase(), sub = (t.sp ?? t.p ?? '').toLowerCase();
    policy = r.dmarcFrom ? sub : main;
    pct = t.pct && /^\d+$/.test(t.pct) ? Number(t.pct) : 100;
    const from = r.dmarcFrom ? ` This rule comes from ${r.dmarcFrom}.` : '';
    const some = pct < 100 ? ` for ${pct}% of mail` : '';
    if (!['none', 'quarantine', 'reject'].includes(policy)) { policy = null; checks.push({ id: 'dmarc', label: 'DMARC', status: 'bad', found: dmarc, says: `The DMARC record has no valid policy (p=), so receivers ignore it.${from}`, fix: 'Set p=none, p=quarantine or p=reject.' }); }
    else if (policy === 'reject' && pct >= 100) checks.push({ id: 'dmarc', label: 'DMARC', status: 'good', found: dmarc, says: `DMARC is at reject: email faking this domain is blocked by Gmail, Outlook and most others.${from}` });
    else if (policy === 'quarantine') checks.push({ id: 'dmarc', label: 'DMARC', status: 'warn', found: dmarc, says: `DMARC is at quarantine${some}: fakes go to spam, not blocked.${from}`, fix: 'When your reports show only real senders, move to p=reject.' });
    else if (policy === 'reject') checks.push({ id: 'dmarc', label: 'DMARC', status: 'warn', found: dmarc, says: `DMARC is at reject, but only${some}.${from}`, fix: 'Remove pct= (or set pct=100).' });
    else checks.push({ id: 'dmarc', label: 'DMARC', status: 'bad', found: dmarc, says: `DMARC is at p=none: it only reports fakes, it doesn’t stop them. Anyone can still send as this domain.${from}`, fix: 'Read the reports, fix your real senders, then move to p=quarantine and p=reject.' });
    subOpen = !r.dmarcFrom && sub === 'none' && main !== 'none';
    if (subOpen) checks.push({ id: 'dmarc', label: 'DMARC for subdomains', status: 'bad', found: 'sp=none', says: `Names under this domain, such as billing.${domain}, can still be faked.`, fix: 'Remove sp=none, or set sp=reject.' });
    if (!t.rua && !r.dmarcFrom) checks.push({ id: 'dmarc', label: 'DMARC reports', status: 'info', found: null, says: 'No report address (rua=): you won’t see who is sending as you.', fix: `Add rua=mailto:dmarc@${domain} to the DMARC record.` });
  }

  checks.push(sendsMail
    ? { id: 'mx', label: 'Mail servers (MX)', status: 'info', found: r.mx.join(', '), says: 'This domain receives email.' }
    : { id: 'mx', label: 'Mail servers (MX)', status: 'info', found: null, says: 'No mail servers: this domain doesn’t receive email. Domains that send none should still publish v=spf1 -all and DMARC p=reject.' });

  checks.push(r.dkimSelectors.length
    ? { id: 'dkim', label: 'DKIM', status: 'good', found: r.dkimSelectors.map((s) => `${s}._domainkey`).join(', '), says: 'Signing keys found, so real email from this domain can be signed.' }
    : { id: 'dkim', label: 'DKIM', status: sendsMail ? 'warn' : 'info', found: null, says: `No DKIM key at the ${DKIM_SELECTORS.length} common names checked. Your provider may use another name; check its settings.`, fix: sendsMail ? 'Turn on DKIM signing in your mail provider’s admin settings.' : undefined });

  if (r.mtaSts.some((t) => /^v=STSv1/i.test(t))) checks.push({ id: 'mta-sts', label: 'MTA-STS', status: 'info', found: r.mtaSts[0]!, says: 'MTA-STS is announced. Whether it is enforced is written in a file on the domain’s website, which wasn’t read here.' });
  else if (sendsMail) checks.push({ id: 'mta-sts', label: 'MTA-STS', status: 'info', found: null, says: 'No MTA-STS: incoming mail can be downgraded to unencrypted. Nice to have.' });
  if (r.bimi.some((t) => /^v=BIMI1/i.test(t))) checks.push({ id: 'bimi', label: 'BIMI', status: 'info', found: r.bimi[0]!, says: 'A logo is published. Some mail apps show it, and most of them ask for a certificate first, which wasn’t checked here.' });

  // +all makes every server on the internet a valid sender, and then DMARC passes too.
  const open = q === '+' && spfs.length === 1;
  const enforce = policy === 'reject' || policy === 'quarantine';
  const grade: Grade = open || !enforce || pct === 0 ? 'spoofable' : policy === 'reject' && pct >= 100 && !subOpen ? 'protected' : 'partial';
  const headline = grade === 'protected'
    ? `${domain} is well protected: email faking it is rejected.`
    : open
      ? `Anyone can send email that looks like it comes from ${domain}: its SPF record allows every server.`
      : grade === 'spoofable'
        ? `Anyone can send email that looks like it comes from ${domain}.`
        : pct < 100
          ? `${domain} is partly protected: its rule covers only ${pct}% of mail.`
          : subOpen
            ? `${domain} is partly protected: names under it can still be faked.`
            : `${domain} is partly protected: fakes are sent to spam, not blocked.`;
  return { domain, grade, headline, checks };
}

/** A domain as typed by a person: an address, a URL or a bare name. */
export function cleanDomain(input: string): string | null {
  let d = input.trim().toLowerCase();
  if (d.includes('@')) d = d.split('@').pop()!;
  d = d.replace(/^[a-z]+:\/\//, '').split(/[/?#:]/)[0]!.replace(/\.$/, '');
  return /^(?=.{3,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/.test(d) ? d : null;
}

type Fetch = (url: string) => Promise<{ ok: boolean; json(): Promise<unknown> }>;

/** Thrown for a name that isn't registered, so it is never graded as if it were real. */
export class NoSuchDomain extends Error {}

async function txt(fetcher: Fetch, name: string, type = 'TXT', mustExist = false): Promise<string[]> {
  const r = await fetcher(`https://dns.google/resolve?name=${encodeURIComponent(name)}&type=${type}`);
  if (!r.ok) throw new Error('The DNS lookup failed. Try again.');
  const j = (await r.json()) as { Status?: number; Answer?: { type: number; data: string }[] };
  if (j.Status === 3) { if (mustExist) throw new NoSuchDomain(`${name} doesn’t exist. Check the spelling.`); return []; }
  if (j.Status) throw new Error(`The mail records of ${name} couldn’t be read. Try again later.`);
  return (j.Answer ?? []).filter((a) => (type === 'MX' ? a.type === 15 : a.type === 16)).map((a) => (type === 'MX' ? a.data.split(' ').pop()!.replace(/\.$/, '') : a.data.replace(/^"|"$/g, '').replace(/"\s*"/g, ''))).filter(Boolean);
}

const spfOf = (records: string[]) => records.find((t) => /^v=spf1(\s|$)/i.test(t));

/** Follows include: and redirect= the way a receiver does, stopping past the limit of 10 lookups. */
async function walkSpf(fetcher: Fetch, record: string): Promise<{ lookups: number; target?: string }> {
  let lookups = 0;
  const visit = async (rec: string): Promise<string | undefined> => {
    let target: string | undefined;
    for (const t of rec.split(/\s+/).slice(1)) {
      if (lookups > 10) return target;
      const m = t.match(/^[-~?+]?(include|a|mx|exists|ptr)(?::|\/|$)([^/\s]*)/i) ?? t.match(/^(redirect)=(\S+)/i);
      if (!m) continue;
      const kind = m[1]!.toLowerCase();
      if (kind === 'redirect' && rec.split(/\s+/).some((x) => /^[-~?+]?all$/i.test(x))) continue;
      lookups++;
      if ((kind !== 'include' && kind !== 'redirect') || !m[2] || m[2].includes('%')) continue;
      const next = spfOf(await txt(fetcher, m[2]).catch(() => []));
      const end = next ? await visit(next) : undefined;
      if (kind === 'redirect') target = end ?? next;
    }
    return target;
  };
  const target = await visit(record);
  return { lookups, ...(target ? { target } : {}) };
}

/** Looks the records up with Google Public DNS (only the domain name is sent) and evaluates them. */
export async function lookupPosture(domain: string, fetcher: Fetch = (u) => fetch(u)): Promise<Posture> {
  const org = registrableDomain(domain);
  const [root, own, mx, mtaSts, bimi, ...dkim] = await Promise.all([
    txt(fetcher, domain, 'TXT', true), txt(fetcher, `_dmarc.${domain}`), txt(fetcher, domain, 'MX'), txt(fetcher, `_mta-sts.${domain}`).catch(() => []), txt(fetcher, `default._bimi.${domain}`).catch(() => []),
    ...DKIM_SELECTORS.map((s) => txt(fetcher, `${s}._domainkey.${domain}`).catch(() => [])),
  ]);
  const has = own.some((t) => /^v=DMARC1/i.test(t));
  const inherited = !has && org && org !== domain ? await txt(fetcher, `_dmarc.${org}`) : null;
  const spf = spfOf(root);
  const walked = spf ? await walkSpf(fetcher, spf) : null;
  const dkimSelectors = DKIM_SELECTORS.filter((_, i) => dkim[i]!.some((t) => /p=\s*[A-Za-z0-9+/]/.test(t)));
  return evaluate(domain, { txt: root, dmarc: inherited ?? own, mx, dkimSelectors, mtaSts, bimi, spfLookups: walked?.lookups, spfTarget: walked?.target, ...(inherited?.length ? { dmarcFrom: org } : {}) });
}
