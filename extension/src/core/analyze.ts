import { isAttachedEmail, normalizeRaw, parseEmail, unreadableReason, unreadParts } from './parse';
import { mergeFindings, scoreFindings, sortFindings } from './score';
import { registrableDomain } from '../lib/domain';
import type { Finding, Forensics, ParsedEmail, Report } from './types';
import { analyzeAuth, NO_AUTH } from '../analyzers/auth';
import { analyzeSender } from '../analyzers/sender';
import { analyzeContent } from '../analyzers/content';
import { analyzeLinks, MAX_LINKS } from '../analyzers/links';
import { analyzeAttachments } from '../analyzers/attachments';
import { analyzeTrackers } from '../analyzers/trackers';
import { analyzeBec, paymentText } from '../analyzers/bec';
import { forwardedFindings, readForwarded } from '../analyzers/forwarded';
import { historyFindings, type SenderHistory } from '../analyzers/history';
import { senderTraits } from '../analyzers/fingerprint';
import { findBrandLogos, logoFindings } from '../analyzers/logos';
import { applyTrust, protectionFindings, type ProtectionList } from '../analyzers/protection';
import { matchRadar, radarFindings, radarIndicators, type RadarFeed } from '../analyzers/radar';
import { findQrCodes, qrFindings, qrLinks, type ImageDecoder } from '../analyzers/qr';
import { deliveryPath, entryHop, originIp, receivedFindings } from '../analyzers/received';
import { dkimFindings } from '../analyzers/dkim';
import { arcFindings, readArcChain } from '../analyzers/arc';
import { identityFindings } from '../analyzers/identity';
import { familiarFindings } from '../analyzers/familiar';
import { detectLanguage } from '../analyzers/languages';
import { payeeAccounts } from '../analyzers/payee';
import { obfuscationFindings } from '../analyzers/obfuscation';
import { replayFindings } from '../analyzers/replay';
import { PLATFORMS, archivePasswordFindings, callbackFindings, clickFixFindings, consentLureFindings, jobScamFindings, platformAbuseFindings } from '../analyzers/techniques';
import { calendarFindings, calendarLinks, readInvites } from '../analyzers/calendar';
import { ruleFindings } from '../analyzers/rules';
import { publicInfo, readDkimSignatures } from '../lib/dkim';
import { splitRawMessage } from '../lib/rawMessage';
import { getHeaders } from './parse';

export interface AnalyzeOptions {
  /** Who normally emails this user, for "first contact" and impersonation checks. */
  history?: SenderHistory;
  /** Your protected brands, protected contacts and trusted senders. */
  protection?: ProtectionList;
  /** Anonymous fingerprints of scams other Unmask users reported (Scam radar). */
  radar?: RadarFeed;
  /** Decodes images for QR-code scanning. Without it, only PDF images that need no decoder are scanned. */
  decodeImage?: ImageDecoder;
}

/** Emails inside emails are followed this many levels down. */
const MAX_EMAIL_DEPTH = 2;

/** A report that says only "couldn't check this", and why. */
function notCheckedReport(email: ParsedEmail | null, reason: string): Report {
  return {
    email: email ?? { headers: [], from: null, sender: null, replyTo: [], returnPath: null, to: [], subject: '', date: null, messageId: null, html: null, text: null, attachments: [] },
    auth: { ...NO_AUTH },
    forensics: { hops: [], originIp: null, dkim: [], arc: [], arcProblem: null },
    links: [],
    attachments: [],
    hidden: [],
    trackers: { pixels: [], trackedLinkCount: 0, services: [], remoteImages: 0 },
    previewText: '',
    qrCodes: [],
    annotatedHtml: null,
    findings: [],
    score: 0,
    verdict: 'clear',
    notChecked: reason,
  };
}

const RUNS = /\.(?:exe|scr|msi|bat|cmd|ps1|vbs|jse?|wsf|hta|lnk|jar|iso|img|vhdx?|one|docm|dotm|xlsm|xlsb|pptm|apk)$/i;
const PAGE = /\.(?:s?html?|svg)$/i;

/** In Outlook on the web only the names of files can be read (see outlookDom.ts). The name alone can give one away. */
function outlookFiles(email: ParsedEmail): { unchecked: string[]; findings: Finding[] } {
  const unchecked: string[] = [];
  const findings: Finding[] = [];
  const pictures = Number(getHeaders(email, 'x-unmask-pictures-not-read')[0] ?? 0);
  if (pictures > 0) unchecked.push(`${pictures === 1 ? 'A picture' : `${Math.min(pictures, 99)} pictures`} in this email couldn’t be read, so any QR code in ${pictures === 1 ? 'it' : 'them'} wasn’t checked.`);
  const packed = getHeaders(email, 'x-unmask-files-not-read')[0];
  if (!packed) return { unchecked, findings };
  const names = JSON.parse(new TextDecoder().decode(Uint8Array.from(atob(packed.trim()), (c) => c.charCodeAt(0)))) as unknown;
  const list = Array.isArray(names) ? names.filter((n): n is string => typeof n === 'string').slice(0, 20) : [];
  if (!list.length) return { unchecked, findings };
  unchecked.push(`${list.length === 1 ? 'The attached file' : 'The attached files'} (${list.join(', ')}). Outlook doesn’t show file contents to extensions. Download the email and drop it on Unmask to check ${list.length === 1 ? 'it' : 'them'}.`);
  const bad = list.find((n) => RUNS.test(n)) ?? list.find((n) => PAGE.test(n));
  if (bad) {
    const page = !RUNS.test(bad);
    findings.push({ id: 'risky-file-name', category: 'attachments', severity: page ? 'medium' : 'high', points: page ? 15 : 25, title: page ? 'An attached file is a web page' : 'An attached file is a type that can run programs', detail: `${bad}. ${page ? 'Scammers attach fake sign-in pages, because mail filters check links more than files.' : 'People rarely send files like this by email, and opening one can install harmful software.'}`, plain: page ? 'An attached file is really a web page, a common way to show a fake sign-in.' : 'An attached file could harm your computer if you open it.' });
  }
  return { unchecked, findings };
}

/** What an attached email's verdict means for the email carrying it. */
function attachedEmailFindings(list: NonNullable<Report['attachedEmails']>): Finding[] {
  return list.flatMap(({ filename, report }): Finding[] => {
    if (report.verdict === 'clear') return [];
    const high = report.verdict === 'high';
    const why = report.findings.filter((f) => f.points > 0).slice(0, 3).map((f) => f.title);
    return [{
      id: `attached-email-${high ? 'high' : 'suspicious'}`,
      category: 'attachments',
      severity: high ? 'critical' : 'medium',
      points: high ? Math.max(40, Math.min(report.score, 60)) : 20,
      title: high ? 'The email attached to this one looks like a scam' : 'The email attached to this one looks suspicious',
      detail: `${filename}${report.email.from ? `, from ${report.email.from.address}` : ''}: ${why.join('; ')}.`,
      plain: high ? 'The email attached to it looks like a scam.' : 'The email attached to it has warning signs.',
      target: { kind: 'tab', tab: 'attachments' },
    }];
  });
}

/**
 * Full local analysis of a raw email. Makes no network requests: everything
 * here runs on the user's machine. Online checks are added later with
 * `withExtraFindings`.
 *
 * Every check runs on its own: an email crafted to make one of them fail
 * still gets the results of all the others, and the report says what is missing.
 */
export async function analyzeRawEmail(raw: string | ArrayBuffer | Uint8Array, opts: AnalyzeOptions = {}, depth = 0): Promise<Report> {
  raw = normalizeRaw(raw);
  let email: ParsedEmail;
  try {
    email = await parseEmail(raw);
  } catch {
    return notCheckedReport(null, unreadableReason(raw, null)!);
  }
  const unreadable = unreadableReason(raw, email);
  if (unreadable) return notCheckedReport(email, unreadable);

  const failed: string[] = [];
  const attempt = <T>(what: string, fallback: T, fn: () => T): T => {
    try {
      return fn();
    } catch {
      failed.push(what);
      return fallback;
    }
  };
  const attemptAsync = async <T>(what: string, fallback: T, fn: () => Promise<T>): Promise<T> => {
    try {
      return await fn();
    } catch {
      failed.push(what);
      return fallback;
    }
  };

  const hops = attempt('delivery path', [], () => deliveryPath(getHeaders(email, 'received')));
  const { auth, findings: authFindings } = attempt('sender verification', { auth: { ...NO_AUTH }, findings: [] }, () => analyzeAuth(email, hops));
  const rawMessage = splitRawMessage(raw);
  const signatures = await attemptAsync('signatures', [], () => readDkimSignatures(rawMessage));
  const arc = attempt('forwarding record', { sets: [], problem: null }, () => readArcChain(rawMessage));
  const forensics: Forensics = { hops, originIp: attempt('delivery path', null, () => originIp(hops, getHeaders(email, 'x-originating-ip')[0])), dkim: signatures.map(publicInfo), arc: arc.sets, arcProblem: arc.problem };
  const pathFindings = [
    ...attempt('delivery path', [], () => receivedFindings(hops, email.date)),
    ...attempt('signatures', [], () => dkimFindings(signatures, rawMessage, auth, entryHop(hops)?.time ?? null, email.from?.domain ?? '')),
    ...attempt('forwarding record', [], () => arcFindings(arc.sets, arc.problem, auth)),
    ...attempt('sender identity', [], () => identityFindings(email, rawMessage, auth)),
  ];
  pathFindings.push(...attempt('replayed email', [], () => replayFindings(email, auth, signatures, pathFindings)));
  // A replayed email passes DMARC by design, so passing proves nothing here.
  if (pathFindings.some((f) => f.id === 'dkim-replay')) authFindings.splice(0, authFindings.length, ...authFindings.filter((f) => f.id !== 'dmarc-pass'));
  // A verified sender whose replies go to webmail is usually a small newsletter, not an impostor:
  // still worth knowing, but not a high-risk sign on its own.
  const platformSender = auth.dmarc === 'pass' && email.from !== null && PLATFORMS.has(registrableDomain(email.from.domain));
  const senderFindings = attempt('sender', [], () => analyzeSender(email, auth.dmarc === 'pass')).map((f) =>
    f.id === 'reply-to-mismatch' && platformSender
      ? { ...f, severity: 'info' as const, points: 0, detail: `${f.detail} Normal for shares and invites: the platform sends the email, and replies go to the person who shared.` }
      : f.id === 'reply-to-mismatch' && f.severity === 'high' && auth.dmarc === 'pass'
      ? { ...f, severity: 'medium' as const, points: 10, detail: `${f.detail} The sender's domain is verified, so this is common for small newsletters; be careful if it asks for money or details.` }
      : f,
  );
  const content = attempt('text', { findings: [], hidden: [], annotatedHtml: null, links: [], visibleText: email.text ?? '', previewText: email.text ?? '', rawText: email.text ?? '', freshText: email.text ?? '' }, () => analyzeContent(email));
  const files = await attemptAsync('attachments', { attachments: [], findings: [], links: [], unchecked: [] }, () => analyzeAttachments(email.attachments));
  const { attachments, findings: attachmentFindings, links: fileLinks } = files;
  // What the attached documents say counts as much as the message: invoice fraud lives there.
  const fileText = attachments.map((a) => a.forensics?.pdf?.pageText ?? a.forensics?.ooxml?.pageText ?? '').filter(Boolean).join(' . ').slice(0, 60_000);
  const qrCodes = await attemptAsync('QR codes', [], () => findQrCodes(email, opts.decodeImage));
  const invites = attempt('calendar invite', [], () => readInvites(email));
  const rawLinks = [...content.links, ...fileLinks, ...attempt('calendar invite', [], () => calendarLinks(invites)), ...qrLinks(qrCodes)];
  const { links, findings: linkFindings } = attempt('links', { links: [], findings: [] }, () => analyzeLinks(rawLinks, email.from?.domain ?? ''));
  // Runs on the body already marked for hidden text, and marks each tracking pixel in it too.
  const { trackers, findings: trackerFindings, annotatedHtml } = attempt('trackers', { trackers: { pixels: [], trackedLinkCount: 0, services: [], remoteImages: 0 }, findings: [], annotatedHtml: null }, () => analyzeTrackers(content.annotatedHtml ?? email.html, links.filter((l) => l.source === 'html' || l.source === 'text')));
  const becFindings = attempt('payment requests', [], () => analyzeBec(email, content.freshText, fileText, platformSender));
  const payees = attempt('payment requests', [], () => payeeAccounts(paymentText(email, content.freshText, fileText)));
  const abuse = attempt('scam patterns', [], () => platformAbuseFindings(email, content.visibleText, auth, links));
  // The platform-abuse finding already explains the phone number; don't count it twice.
  const techniqueFindings = [
    () => (abuse.length ? [] : callbackFindings(email, `${content.visibleText} ${fileText}`, auth)),
    () => abuse,
    () => consentLureFindings(content.visibleText, links),
    () => clickFixFindings(content.visibleText, email, attachments),
    () => archivePasswordFindings(content.visibleText, email.subject, attachments),
    () => obfuscationFindings(email.html, content.rawText),
    () => jobScamFindings(email, content.visibleText, auth),
    () => calendarFindings(email, auth, invites),
    () => ruleFindings({ email, visibleText: content.visibleText, auth, hasLinkLike: links.length > 0 || attachments.some((a) => !a.inline) }),
  ].flatMap((check) => attempt<Finding[]>('scam patterns', [], check));
  const forwarded = attempt('forwarded email', null, () => readForwarded(email, email.html ? content.visibleText : email.text ?? ''));
  const familiar = attempt('familiar names', [], () => familiarFindings(email, opts.history));
  const pressure = [...content.findings, ...becFindings].some((f) => ['credential-request', 'html-form', 'urgency', 'bec-bank-change', 'bec-payment', 'bec-gift-card'].includes(f.id));
  const logos = await attemptAsync('logos', [], () => findBrandLogos(email, opts.decodeImage));
  const fakeLogoFindings = attempt('logos', [], () => logoFindings(email, logos, pressure));
  const protectFindings = opts.protection ? attempt('protection list', [], () => protectionFindings(email, auth, links, opts.protection!)) : [];
  const verifiedTrusted = protectFindings.some((f) => f.id === 'trusted-sender' && f.points < 0);
  // A verified trusted sender is by definition not a stranger.
  const pastFindings = (opts.history ? attempt('sender history', [], () => historyFindings(email, opts.history!, senderTraits(email, auth, hops, links), payees)) : []).filter((f) => !(verifiedTrusted && f.id === 'first-contact'));

  // Compared on this device: the reported fingerprints were downloaded, nothing about this email is sent.
  const radarHits = opts.radar?.entries.length && !verifiedTrusted ? await attemptAsync('Scam radar', [], async () => radarFindings(matchRadar(await radarIndicators({ email, links, attachments }), opts.radar!))) : [];

  // "Forward as attachment": the email that matters is the one inside.
  const attachedEmails: NonNullable<Report['attachedEmails']> = [];
  const inner = email.attachments.filter(isAttachedEmail);
  if (depth < MAX_EMAIL_DEPTH) for (const a of inner.slice(0, 5)) attachedEmails.push({ filename: a.filename, report: await analyzeRawEmail(a.content, opts, depth + 1) });

  const unchecked = [...unreadParts(email), ...files.unchecked];
  const namesOnly = attempt('attachment names', { unchecked: [], findings: [] }, () => outlookFiles(email));
  unchecked.push(...namesOnly.unchecked);
  const language = attempt('language', null, () => detectLanguage(content.visibleText));
  if (language && !language.reads) unchecked.push(`The wording: this email seems to be in ${language.name}, which Unmask can’t read yet. Only the sender, links and files were checked.`);
  if (inner.length > attachedEmails.length) unchecked.push('An email attached inside this one was too deep to check.');
  for (const a of attachedEmails) if (a.report.notChecked) unchecked.push(`${a.filename}: ${a.report.notChecked}`);
  if (rawLinks.length > MAX_LINKS) unchecked.push(`Only the first ${MAX_LINKS} links were checked.`);
  if (failed.length) unchecked.push(`${failed.length === 1 ? 'One check' : 'Some checks'} couldn’t run on this email: ${[...new Set(failed)].join(', ')}.`);
  // Real mail doesn't break the checks; an email that does was probably built to.
  const failedFinding: Finding[] = failed.length ? [{ id: 'check-failed', category: 'content', severity: 'medium', points: 10, title: 'Part of this email is malformed, so a check couldn’t run', detail: `Not checked: ${[...new Set(failed)].join(', ')}. Scammers sometimes break an email on purpose to get past checks.`, plain: 'Part of it is broken in a way that stops checks from working.' }] : [];

  const everything = [...authFindings, ...pathFindings, ...senderFindings, ...attempt('forwarded email', [], () => forwardedFindings(email, forwarded)), ...content.findings, ...linkFindings, ...attachmentFindings, ...trackerFindings, ...becFindings, ...techniqueFindings, ...familiar, ...pastFindings, ...qrFindings(qrCodes), ...fakeLogoFindings, ...protectFindings, ...radarHits, ...attachedEmailFindings(attachedEmails), ...namesOnly.findings, ...failedFinding];
  // Trusting a whole shared service (xero.com) says nothing about which of its customers wrote.
  const trustApplies = verifiedTrusted && !platformSender;
  const findings = sortFindings(trustApplies ? applyTrust(everything) : everything);
  const { score, verdict } = scoreFindings(findings);

  return {
    email,
    auth,
    forensics,
    links,
    attachments,
    hidden: content.hidden,
    trackers,
    qrCodes,
    previewText: content.previewText.replace(/\s+/g, ' ').trim().slice(0, 700),
    annotatedHtml: annotatedHtml ?? content.annotatedHtml,
    findings,
    score,
    verdict,
    ...(payees.length ? { payees } : {}),
    ...(unchecked.length ? { unchecked } : {}),
    ...(attachedEmails.length ? { attachedEmails } : {}),
    ...(forwarded ? { forwarded } : {}),
  };
}

export function withExtraFindings(report: Report, extra: Finding[]): Report {
  const findings = mergeFindings(report.findings, extra);
  return { ...report, findings, ...scoreFindings(findings) };
}
