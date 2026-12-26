import type { Finding, HiddenSnippet, LinkSource, ParsedEmail } from '../core/types';
import { hostInfo, safeUrl, sameOrg } from '../lib/domain';
import { bareLinks } from './links';
import { foreignPhrases } from './languages';
import { readable, spaceBlocks, withoutOrdinaryMarks } from './phrasing';

export interface RawLink {
  href: string;
  text: string;
  source: LinkSource;
  origin?: string;
}

/** Form fields that ask for an account, a card or an identity. */
const SENSITIVE_FIELD = /pass|pwd|pin\b|otp|login|user|account|acct|card|cc-?num|cvv|cvc|expir|ssn|social|routing|iban|swift|sort.?code|dob|birth|mother|security.?(?:question|answer)|verification|2fa|mfa|phone|mobile|address|zip|postal/i;

export interface ContentResult {
  findings: Finding[];
  hidden: HiddenSnippet[];
  annotatedHtml: string | null;
  links: RawLink[];
  /** What a person reads, with disguises undone, for matching phrases. */
  visibleText: string;
  /** What a reader sees, once: the HTML part, or the plain text when there is none. */
  previewText: string;
  /** The same text as sent, for the checks that look for the disguise itself. */
  rawText: string;
  /** The message without the earlier emails quoted below it. */
  freshText: string;
}

const URGENCY = [
  /within \d+ (hours?|hrs?|days?)/i,
  /\b(immediately|urgent(ly)?|act now|right away|as soon as possible)\b/i,
  /\b(final|last) (notice|warning|reminder)\b/i,
  /account (has been|will be|is|was) (temporarily )?(suspended|locked|limited|restricted|closed|disabled|deactivated|terminated|on hold)/i,
  /\bunusual (activity|sign[- ]?in|login)\b/i,
  /\bsuspicious (activity|sign[- ]?in|login|transaction)\b/i,
  /\b(expires?|expiring|expired) (today|soon|in \d+)/i,
  /\bpermanently (closed|deleted|suspended|disabled)\b/i,
  /\bfailure to (comply|verify|respond|update)\b/i,
];

/** Your account is or will be closed. */
const THREAT = [
  /\b(?:account|card|access|mailbox|profile|service|fastag|sim)\b[^.\n]{0,30}\b(?:has been|have been|will be|is|was|been) (?:temporarily |permanently )?(?:suspended|locked|limited|restricted|closed|disabled|deactivated|terminated|blocked|deleted)\b/i,
];

const CREDENTIALS = [
  /verify your (account|identity|information|details|email|login)/i,
  /confirm your (password|account|identity|details|information|credentials)/i,
  /update your (payment|billing|account|card|bank) (information|details|method)/i,
  /re-?enter your (password|credentials|details)/i,
  /(log ?in|sign ?in) (now )?to (restore|unlock|verify|reactivate|avoid)/i,
  /\bvalidate your (account|mailbox|email|password)\b/i,
  /\bunlock your account\b/i,
  /\bmailbox (is )?(full|quota|storage)\b/i,
  /\b(password|passcode) (expires?|expired|expiring)\b/i,
  /\b(?:verify|confirm) your (?:card|payment|phone|bank)\b/i,
  /\benter your (?:card (?:details|number)|pin|otp|password|aadhaar)\b/i,
];

const MONEY = [
  /\bgift ?cards?\b/i,
  /\bwire transfer\b/i,
  /\b(bitcoin|btc|usdt|crypto(currency)? wallet)\b/i,
  /\b(payment|invoice) (is )?(overdue|past due|pending)\b/i,
  /\b(you have|you've) (won|been selected)\b/i,
  /\b(unclaimed|claim your) (refund|prize|reward|funds)\b/i,
  /\btax refund\b/i,
  /\b(?:free (?:spins?|chips?|bets?)|no[ -]deposit (?:bonus|needed|required)|welcome (?:bonus|pack)|casino (?:bonus|rewards?)|deposit bonus)\b/i,
];

function matches(text: string, patterns: RegExp[]): string[] {
  const found = new Set<string>();
  for (const p of patterns) {
    const m = text.match(p);
    if (m) found.add(m[0].toLowerCase());
  }
  return [...found];
}

/** Drops the full stop or comma after a link in a sentence. A loop, because the regex is slow on long runs of dots. */
function trimPunctuation(url: string): string {
  let end = Math.min(url.length, 8192);
  while (end > 0 && '.,;:!?'.includes(url[end - 1]!)) end--;
  return url.slice(0, end);
}

/** Very rough colour normalisation for "white text on white background" checks. */
function normColor(c: string | undefined): string | null {
  if (!c) return null;
  const v = c.trim().toLowerCase().replace(/\s+/g, '').replace(/!important$/, '');
  const named: Record<string, string> = { white: '#ffffff', '#fff': '#ffffff', 'rgb(255,255,255)': '#ffffff', black: '#000000', '#000': '#000000', 'rgb(0,0,0)': '#000000', transparent: 'transparent' };
  return named[v] ?? v;
}

function parseStyle(style: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const decl of style.split(';')) {
    const i = decl.indexOf(':');
    if (i > 0) out[decl.slice(0, i).trim().toLowerCase()] = decl.slice(i + 1).trim().toLowerCase();
  }
  return out;
}

function hiddenReason(el: Element, inheritedBg: string | null): string | null {
  const style = parseStyle(el.getAttribute('style') ?? '');
  if (el.hasAttribute('hidden')) return 'hidden attribute';
  if (style['display']?.startsWith('none')) return 'display:none';
  if (style['visibility']?.startsWith('hidden')) return 'visibility:hidden';
  if (style['opacity'] !== undefined && parseFloat(style['opacity']) <= 0.05) return 'fully transparent';
  const fs = style['font-size'];
  if (fs !== undefined && /^0(\.\d+)?(px|pt|em|rem|%)?/.test(fs) && parseFloat(fs) < 1) return 'zero-size font';
  if ((style['max-height'] === '0' || style['max-height'] === '0px' || style['height'] === '0px' || style['height'] === '0') && style['overflow']?.startsWith('hidden')) return 'collapsed to zero height';
  const color = normColor(style['color'] ?? el.getAttribute('color') ?? undefined);
  const bg = normColor(style['background-color'] ?? style['background'] ?? el.getAttribute('bgcolor') ?? undefined) ?? inheritedBg ?? '#ffffff';
  if (color && color === bg) return 'text colour matches the background';
  return null;
}

/**
 * Inspects the body: hidden text, forms, pressure language, tracking pixels,
 * and collects every link for the link analyzer.
 */
export function analyzeContent(email: ParsedEmail): ContentResult {
  const findings: Finding[] = [];
  const hidden: HiddenSnippet[] = [];
  const links: RawLink[] = [];
  let annotatedHtml: string | null = null;
  let visibleText = email.text ?? '';
  let previewText = visibleText;
  let unlinkedText = '';
  let freshText = '';

  if (email.html) {
    const doc = new DOMParser().parseFromString(email.html, 'text/html');

    // Hidden text. Walk top-down so a hidden parent is reported once, not per child.
    const walk = (el: Element, bg: string | null) => {
      const reason = hiddenReason(el, bg);
      if (reason) {
        const text = (el.textContent ?? '').replace(/\s+/g, ' ').trim();
        if (text.length >= 3) {
          hidden.push({ reason, text: text.length > 300 ? `${text.slice(0, 300)}…` : text });
          el.setAttribute('data-unmask-hidden', reason);
        }
        return;
      }
      const style = parseStyle(el.getAttribute('style') ?? '');
      const ownBg = normColor(style['background-color'] ?? style['background'] ?? el.getAttribute('bgcolor') ?? undefined);
      for (const child of Array.from(el.children)) walk(child, ownBg ?? bg);
    };
    if (doc.body) walk(doc.body, null);
    annotatedHtml = doc.documentElement.outerHTML;

    // Visible text (with hidden nodes removed) for phrase matching.
    const clone = doc.body?.cloneNode(true) as HTMLElement | undefined;
    clone?.querySelectorAll('[data-unmask-hidden], style, script, head, title').forEach((n) => n.remove());
    if (clone) spaceBlocks(clone);
    visibleText = `${(clone?.textContent ?? '').replace(/\s+/g, ' ')} ${email.text ?? ''}`;

    // Links
    const shownText = clone?.textContent ?? '';
    if (shownText.trim()) previewText = shownText;
    // A reply quotes the conversation below it; a forward's quote is the message itself.
    clone?.querySelectorAll('.gmail_quote, blockquote[type="cite"], #appendonsend ~ *').forEach((n) => { if (!/forwarded message|^\s*from:/i.test((n.textContent ?? '').slice(0, 200))) n.setAttribute('data-unmask-quote', ''); });
    const fresh = clone?.cloneNode(true) as HTMLElement | undefined;
    fresh?.querySelectorAll('[data-unmask-quote]').forEach((n) => n.remove());
    freshText = readable(fresh?.textContent ?? '');
    clone?.querySelectorAll('a').forEach((n) => n.replaceWith(' '));
    unlinkedText = (clone?.textContent ?? '').slice(0, 200_000);

    // Links drawn in SVG use xlink:href, and picture maps use <area>: both open like any other link.
    doc.querySelectorAll('a, area').forEach((a) => {
      const raw = (a.getAttribute('href') ?? a.getAttribute('xlink:href') ?? '').trim();
      const href = raw.startsWith('//') ? `https:${raw}` : raw;
      if (!href || href.startsWith('#') || /^mailto:|^tel:|^cid:/i.test(href)) return;
      const img = a.querySelector('img[alt]');
      const text = ((a.textContent ?? '').replace(/\s+/g, ' ').trim() || img?.getAttribute('alt') || '').slice(0, 200);
      links.push({ href, text, source: 'html' });
    });

    // Forms inside an email are almost never legitimate.
    const forms = doc.querySelectorAll('form');
    if (forms.length) {
      const password = doc.querySelector('input[type="password" i]');
      // Newsletters carry search and sign-up boxes; phishing forms ask for account, card or identity details.
      // Each form is judged on its own: three search boxes are not one big form.
      const formHarmless = (form: Element): boolean => {
        const fields = [...form.querySelectorAll('input, select, textarea')].filter((el) => !/^(hidden|submit|button|image|reset|checkbox|radio)$/i.test(el.getAttribute('type') ?? ''));
        const sensitive = fields.some((el) => SENSITIVE_FIELD.test(`${el.getAttribute('name') ?? ''} ${el.getAttribute('id') ?? ''} ${el.getAttribute('placeholder') ?? ''} ${el.getAttribute('autocomplete') ?? ''}`));
        // An email box is a sign-up form only when it goes back to the sender; otherwise it collects addresses for phishing.
        const actionHost = (() => { try { return new URL(form.getAttribute('action') ?? '').hostname; } catch { return ''; } })();
        const emailBox = fields.some((el) => /email|e-mail/i.test(`${el.getAttribute('type') ?? ''} ${el.getAttribute('name') ?? ''}`));
        const toSender = !!actionHost && !!email.from?.domain && sameOrg(actionHost, email.from.domain);
        return !sensitive && fields.length <= 2 && (!emailBox || toSender);
      };
      const harmless = !password && [...forms].every(formHarmless);
      findings.push({
        id: 'html-form',
        category: 'content',
        severity: password ? 'critical' : harmless ? 'low' : 'high',
        points: password ? 35 : harmless ? 4 : 20,
        title: password ? 'The email contains a password field' : harmless ? 'The email contains a search or sign-up box' : 'The email contains a form that asks for details',
        target: { kind: 'body' },
        detail: harmless
          ? `A small form that submits to ${forms[0]!.getAttribute('action') || 'an unknown address'}. Newsletters use these for search and sign-up; never type a password or card number into an email.`
          : `Form submits to ${forms[0]!.getAttribute('action') || 'an unknown address'}. Legitimate services never ask you to type credentials into an email.`,
      });
    }

    // A message that is only a picture: filters can't read it, and the picture is the lure.
    const images = doc.querySelectorAll('img').length;
    const words = shownText.replace(/\s+/g, '');
    const plainWords = (email.text ?? '').replace(/https?:\/\/\S+/g, '').replace(/\s+/g, '');
    if (images > 0 && words.length < 40 && plainWords.length < 40) {
      const linked = doc.querySelector('a[href] img');
      findings.push({
        id: 'image-only',
        category: 'content',
        severity: linked ? 'medium' : 'low',
        points: linked ? 10 : 4,
        title: linked ? 'The whole message is a clickable picture' : 'The message is only a picture',
        detail: 'There is almost no text: everything you read is inside an image, which spam filters cannot read. Scammers do this to hide their wording.',
        target: { kind: 'body' },
      });
    }

    if (doc.querySelector('script')) {
      findings.push({ id: 'html-script', category: 'content', target: { kind: 'body' }, severity: 'low', points: 5, title: 'The email contains JavaScript', detail: 'Email clients block it, but its presence suggests a hand-crafted malicious message.' });
    }

    if (hidden.length) {
      const total = hidden.reduce((n, h) => n + h.text.length, 0);
      // Newsletters hide preview lines and mobile-only blocks; only large amounts are a filter-evasion signal.
      const big = total > 600;
      findings.push({
        id: 'hidden-text',
        category: 'content',
        target: { kind: 'hidden' },
        severity: big ? 'medium' : total > 200 ? 'low' : 'info',
        points: big ? 8 : total > 200 ? 3 : 0,
        title: `${hidden.length} hidden text block${hidden.length > 1 ? 's' : ''} (${total} characters)`,
        detail: big
          ? 'Large amounts of invisible text are used to trick spam filters. Newsletters sometimes hide a short preview line, which is harmless.'
          : 'Short hidden text is often just an inbox preview line.',
      });
    }
  }

  // Plain-text URLs (and URLs only present in the text part).
  const seen = new Set(links.map((l) => l.href));
  for (const m of (email.text ?? '').matchAll(/\bhttps?:\/\/[^\s<>"')\]]+/gi)) {
    const href = trimPunctuation(m[0]);
    if (!seen.has(href)) {
      seen.add(href);
      links.push({ href, text: href, source: 'text' });
    }
  }

  // Websites written without https://. In an HTML email, only text that isn't already a link.
  const known = new Set(links.map((l) => hostInfo(safeUrl(l.href)?.hostname ?? '').host));
  for (const href of bareLinks(email.html ? unlinkedText : (email.text ?? ''))) {
    const host = hostInfo(safeUrl(href)?.hostname ?? '').host;
    if (host && !known.has(host)) links.push({ href, text: href.replace(/^https:\/\//, ''), source: 'text' });
  }

  const rawText = withoutOrdinaryMarks(visibleText);
  visibleText = readable(visibleText);
  if (!email.html) freshText = visibleText;
  const haystack = `${readable(email.subject)}. ${visibleText}`;
  const threats = [...matches(haystack, THREAT), ...foreignPhrases(haystack, 'threat')];
  const urgency = [...new Set([...matches(haystack, URGENCY), ...foreignPhrases(haystack, 'urgency'), ...foreignPhrases(haystack, 'threat')].map((u) => u.toLowerCase()))];
  if (urgency.length) {
    findings.push({ id: 'urgency', category: 'content', severity: urgency.length > 1 ? 'medium' : 'low', points: urgency.length > 1 ? 12 : 5, title: 'Uses pressure and urgency', target: { kind: 'text', phrases: urgency }, detail: `Phrases like ${urgency.slice(0, 3).map((u) => `"${u}"`).join(', ')} are designed to make you act before thinking.` });
  }
  // "Please confirm your details at reception" asks for nothing online: that needs a link, a form or a file.
  const somewhere = links.length > 0 || email.attachments.length > 0 || /<(?:form|input)\b/i.test(email.html ?? '');
  const creds = [...matches(haystack, CREDENTIALS).filter((c) => somewhere || !/(?:details|information)$/i.test(c)), ...foreignPhrases(haystack, 'credentials')];
  if (creds.length) {
    findings.push({ id: 'credential-request', category: 'content', severity: 'medium', points: 15, title: 'Asks you to verify or re-enter account details', target: { kind: 'text', phrases: creds }, detail: `Found ${creds.slice(0, 3).map((u) => `"${u}"`).join(', ')}.` });
  }
  // Closing the account and asking for its details in one email: the oldest phishing pattern there is.
  const foreignMoney = foreignPhrases(haystack, 'money');
  if (threats.length && (creds.length || (links.length > 0 && foreignMoney.length))) {
    findings.push({ id: 'account-threat', category: 'content', severity: 'medium', points: 12, title: 'Says your account is blocked unless you hand over details', target: { kind: 'text', phrases: threats }, detail: `Found ${threats.slice(0, 2).map((u) => `"${u}"`).join(', ')}. If you have an account there, open its app or website yourself and look; don’t use the link.`, plain: 'It threatens to close your account unless you give it your details.' });
  }
  const parcel = foreignPhrases(haystack, 'parcel');
  if (parcel.length && links.length) {
    findings.push({ id: 'parcel-fee-lure', category: 'content', severity: 'medium', points: 15, title: 'Says a parcel is held until you pay or confirm', target: { kind: 'text', phrases: parcel }, detail: `Found ${parcel.slice(0, 2).map((u) => `"${u}"`).join(', ')}. A small delivery fee is a common way to steal card numbers.`, plain: 'It says a parcel is held until you pay, a common card-stealing trick.' });
  }
  // Unmask never writes inside a message, so a message that shows its verdict is faking it.
  if (/\bunmask\b[^.\n]{0,40}\b(?:no red flags|verified|safe|low risk|risk:? ?\d{1,2}\s*\/\s*100)\b/i.test(haystack) && !/praneeth132006/i.test(email.from?.address ?? '')) {
    findings.push({ id: 'fake-verdict', category: 'content', severity: 'high', points: 25, title: 'Contains a fake Unmask result', target: { kind: 'text', phrases: ['unmask'] }, detail: 'Unmask never writes inside an email. Its results appear only above the message and in its own panel.', plain: 'It shows a made-up “Unmask” safety result.' });
  }
  const money = [...matches(haystack, MONEY), ...foreignMoney];
  if (money.length) {
    findings.push({ id: 'money-lure', category: 'content', severity: foreignMoney.length > 1 ? 'medium' : 'low', points: foreignMoney.length > 1 ? 25 : 8, title: 'Mentions money, prizes or payments', target: { kind: 'text', phrases: money }, detail: `Found ${money.slice(0, 3).map((u) => `"${u}"`).join(', ')}.` });
  }

  // A long run of random characters is there to make every copy look different to spam filters.
  const filler = email.html ? visibleText.slice(0, 4000).match(/(?:^|\s)([A-Za-z0-9]{80,})(?=\s|$)/)?.[1] : undefined;
  if (filler && /[a-z]/.test(filler) && /[A-Z]/.test(filler) && /\d/.test(filler) && !/^(.)\1+$/.test(filler)) {
    findings.push({ id: 'random-filler', category: 'content', severity: 'medium', points: 10, title: 'Contains a long block of random characters', detail: `“${filler.slice(0, 24)}…” means nothing. Senders of bulk scams add text like this so each copy looks different to spam filters.`, plain: 'It has gibberish added to slip past spam filters.' });
  }

  return { findings, hidden, annotatedHtml, links, visibleText, previewText: readable(previewText), rawText, freshText };
}
