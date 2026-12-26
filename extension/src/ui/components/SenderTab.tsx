import { useState, type ReactNode } from 'react';
import { sanitizeProtection } from '../../analyzers/protection';
import { loadOwnProtection, updateProtection } from '../../lib/protectionStore';
import { pinMatches } from '../../lib/family';
import { DEFAULT_SETTINGS, type Settings } from '../../lib/settings';
import type { AuthResult, Report } from '../../core/types';
import type { DomainAge } from '../../integrations/rdap';
import type { DomainIntel } from '../../integrations/domainIntel';
import { registrableDomain } from '../../lib/domain';
import { Icon } from './Icon';
import { Button, Card, ErrorText, Mono, Pill, SectionTitle, Spinner, type Async } from './ui';

const AUTH_SEVERITY: Record<AuthResult, 'good' | 'high' | 'medium' | 'low' | 'info'> = {
  pass: 'good',
  fail: 'high',
  softfail: 'medium',
  neutral: 'low',
  none: 'low',
  temperror: 'info',
  permerror: 'medium',
  policy: 'info',
  unknown: 'info',
};

const AUTH_HELP: Record<string, string> = {
  SPF: 'Was the sending server allowed to send for this domain?',
  DKIM: 'Is the message digitally signed and unchanged?',
  DMARC: 'Does the From address match what was verified?',
};

function Row({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="grid grid-cols-[92px_1fr] gap-2 px-3 py-2 text-xs">
      <div className="text-[var(--text-3)]">{label}</div>
      <div className="min-w-0 break-words">{children}</div>
    </div>
  );
}

export function SenderTab({
  report,
  settings = DEFAULT_SETTINGS,
  domainAge,
  intel,
  onCheckIntel,
  onCheckAge,
  onHoverSender,
}: {
  report: Report;
  settings?: Settings;
  domainAge: Async<DomainAge> | undefined;
  intel?: Async<DomainIntel>;
  onCheckIntel?: () => void;
  onCheckAge: () => void;
  /** Outline the sender in the Gmail message while hovered. */
  onHoverSender?: (on: boolean) => void;
}) {
  const { email, auth } = report;
  const from = email.from;
  const fromOrg = from ? registrableDomain(from.domain) : '';
  const senderFindings = report.findings.filter((f) => f.category === 'sender' && f.points > 0);

  return (
    <div>
      <SectionTitle>Who really sent it</SectionTitle>
      <Card className="!p-0 divide-y divide-[var(--border)]" onMouseEnter={() => onHoverSender?.(true)} onMouseLeave={() => onHoverSender?.(false)}>
        <Row label="Display name">{from?.name || <span className="text-[var(--text-3)]">(none)</span>}</Row>
        <Row label="Address">
          <Mono className="!text-[var(--text)]">{from?.address ?? 'missing'}</Mono>
        </Row>
        <Row label="Domain">
          <Mono>{fromOrg || '—'}</Mono>
        </Row>
        <Row label="Replies go to">
          {email.replyTo.length ? email.replyTo.map((r) => <Mono key={r.address} className="block">{r.address}</Mono>) : <span className="text-[var(--text-3)]">the sender</span>}
        </Row>
        <Row label="Bounces go to">{email.returnPath ? <Mono>{email.returnPath}</Mono> : <span className="text-[var(--text-3)]">—</span>}</Row>
        <Row label="Sent">{email.date ? new Date(email.date).toLocaleString() : '—'}</Row>
        <Row label="Domain age">
          {domainAge?.status === 'loading' && (
            <span className="inline-flex items-center gap-1.5 text-[var(--text-3)]">
              <Spinner /> Looking up…
            </span>
          )}
          {domainAge?.status === 'done' && domainAge.value.notFound && <span className="font-medium text-[var(--warn)]">No registration record found</span>}
          {domainAge?.status === 'done' &&
            !domainAge.value.notFound &&
            (domainAge.value.created ? (
              <span className={domainAge.value.ageDays! < 180 ? 'font-medium text-[var(--bad)]' : ''}>
                {domainAge.value.ageDays! < 365 ? `${domainAge.value.ageDays} days` : `${(domainAge.value.ageDays! / 365).toFixed(1)} years`}{' '}
                <span className="font-normal text-[var(--text-3)]">(since {domainAge.value.created.slice(0, 10)})</span>
              </span>
            ) : (
              <span className="text-[var(--text-3)]">The registry doesn’t publish it</span>
            ))}
          {domainAge?.status === 'error' && <ErrorText>{domainAge.error}</ErrorText>}
          {(!domainAge || domainAge.status === 'idle') && fromOrg && (
            <Button className="!py-0.5" onClick={onCheckAge}>
              Check domain age
            </Button>
          )}
        </Row>
        <Row label="First TLS cert">
          {intel?.status === 'loading' && (
            <span className="inline-flex items-center gap-1.5 text-[var(--text-3)]">
              <Spinner /> Checking certificate logs…
            </span>
          )}
          {intel?.status === 'done' && intel.value.cert && (
            intel.value.cert.firstSeen ? (
              <span className={intel.value.cert.ageDays! < 30 ? 'font-medium text-[var(--bad)]' : ''}>
                {intel.value.cert.ageDays! < 365 ? `${intel.value.cert.ageDays} days ago` : `${(intel.value.cert.ageDays! / 365).toFixed(1)} years ago`}{' '}
                <span className="font-normal text-[var(--text-3)]">({intel.value.cert.firstSeen.slice(0, 10)})</span>
              </span>
            ) : (
              <span className="text-[var(--text-3)]">No certificate ever issued</span>
            )
          )}
          {intel?.status === 'done' && !intel.value.cert && (
            intel.value.mail ? (
              <span className="text-[var(--text-3)]">
                Certificate logs didn’t answer.{' '}
                {onCheckIntel && (
                  <button type="button" className="font-medium text-[var(--accent)] underline" onClick={onCheckIntel}>
                    Try again
                  </button>
                )}
              </span>
            ) : (
              <span className="text-[var(--text-3)]">Not checked for well-known providers</span>
            )
          )}
          {intel?.status === 'error' && <ErrorText>{intel.error}</ErrorText>}
          {(!intel || intel.status === 'idle') && fromOrg && onCheckIntel && (
            <Button className="!py-0.5" onClick={onCheckIntel}>
              Check domain records
            </Button>
          )}
        </Row>
        {intel?.status === 'done' && intel.value.mail && (
          <Row label="Mail records">
            <span className="flex flex-wrap gap-1">
              <Pill severity={intel.value.mail.mx.length ? 'good' : 'medium'}>MX {intel.value.mail.mx.length ? '✓' : 'missing'}</Pill>
              <Pill severity={intel.value.mail.spf ? 'good' : 'low'}>SPF {intel.value.mail.spf ? '✓' : 'missing'}</Pill>
              <Pill severity={intel.value.mail.dmarc ? 'good' : 'low'}>DMARC {intel.value.mail.dmarc ? '✓' : 'missing'}</Pill>
            </span>
          </Row>
        )}
      </Card>

      {from?.address && <ProtectButtons key={from.address} report={report} settings={settings} />}

      {senderFindings.length > 0 && (
        <>
          <SectionTitle>Problems with the sender</SectionTitle>
          <Card className="!p-0 divide-y divide-[var(--border)]">
            {senderFindings.map((f) => (
              <div key={f.id} className="flex gap-2 px-3 py-2">
                <Pill severity={f.severity}>{f.severity}</Pill>
                <div className="min-w-0 text-xs">
                  <div className="font-medium">{f.title}</div>
                  {f.detail && <div className="mt-0.5 text-[var(--text-2)]">{f.detail}</div>}
                </div>
              </div>
            ))}
          </Card>
        </>
      )}

      <SectionTitle>Authentication {auth.server && <span className="font-normal normal-case tracking-normal">· checked by {auth.server}</span>}</SectionTitle>
      <Card className="!p-0 divide-y divide-[var(--border)]">
        {(
          [
            ['SPF', auth.spf, auth.spfDomain],
            ['DKIM', auth.dkim, auth.dkimDomains.join(', ') || null],
            ['DMARC', auth.dmarc, auth.dmarcDomain],
          ] as const
        ).map(([name, result, domain]) => (
          <div key={name} className="flex items-start justify-between gap-3 px-3 py-2.5">
            <div>
              <div className="text-xs font-semibold">{name}</div>
              <div className="text-[11px] text-[var(--text-3)]">{AUTH_HELP[name]}</div>
            </div>
            <div className="shrink-0 text-right">
              <Pill severity={AUTH_SEVERITY[result]}>{result}</Pill>
              {domain && <div className="mt-0.5 max-w-[120px] truncate font-mono text-[10px] text-[var(--text-3)]">{domain}</div>}
            </div>
          </div>
        ))}
        {!auth.raw && <p className="px-3 py-2.5 text-xs text-[var(--text-2)]">No authentication results were found. Forwarded or pasted emails often lose them.</p>}
      </Card>
    </div>
  );
}

/** Findings that say the sender may not be who they claim: never offer to remember such an address as the real one. */
const DOUBTED = /^(?:sender-lookalike|brand-impersonation|display-name-email|freemail-org|contact-impersonation|history-brand-mismatch|protected-|trusted-spoof|dmarc-fail|webmail-forged|multiple-from|disguised-from|auth-results-forged)/;

/** Adds this sender to the protection list, after showing exactly which address will be remembered. */
function ProtectButtons({ report, settings }: { report: Report; settings: Settings }) {
  const { name, address } = report.email.from!;
  const verified = report.auth.dmarc === 'pass';
  const locked = settings.familyMode && !!settings.familyPinHash;
  const [asking, setAsking] = useState<'trusted' | 'contact' | null>(null);
  const [pin, setPin] = useState('');
  const [problem, setProblem] = useState<string | null>(null);
  const [done, setDone] = useState<{ note: string; undo: () => Promise<unknown> } | null>(null);

  if (report.verdict !== 'clear' || report.notChecked || report.findings.some((f) => f.points > 0 && DOUBTED.test(f.id))) {
    return <p className="mt-2 text-[11px] text-[var(--text-3)]">You can’t trust or protect a sender from an email with warnings: that would save a possible scammer’s address as the real one. To add the real person or company, use Settings → People and companies I trust.</p>;
  }

  const same = (n: string) => n.trim().toLowerCase() === name.trim().toLowerCase();
  const add = async (kind: 'trusted' | 'contact') => {
    if (locked && !(await pinMatches(pin, settings.familyPinSalt, settings.familyPinHash))) {
      setProblem('That PIN isn’t right.');
      return;
    }
    const before = await loadOwnProtection();
    if (kind === 'contact' && before.contacts.some((c) => same(c.name) && !c.addresses.includes(address.toLowerCase()))) {
      setProblem(`${name} is already on your list with another address. If this one is real too, add it in Settings → People and companies I trust.`);
      return;
    }
    const has = kind === 'trusted' ? before.trusted.includes(address.toLowerCase()) : before.contacts.some((c) => same(c.name));
    await updateProtection((l) => sanitizeProtection(kind === 'trusted' ? { ...l, trusted: [...l.trusted, address] } : { ...l, contacts: [...l.contacts.filter((c) => !same(c.name)), ...(has ? l.contacts.filter((c) => same(c.name)) : [{ name, addresses: [address] }])] }));
    setAsking(null);
    setDone({
      note: kind === 'trusted' ? `${address} is now trusted. Doubts about who sent it are dropped when the email is verified; bad links, risky files and changed bank details still warn.` : `Saved: ${name} writes from ${address}. Anyone else using that name gets a red warning.`,
      undo: () => updateProtection((l) => (has ? l : sanitizeProtection(kind === 'trusted' ? { ...l, trusted: l.trusted.filter((t) => t !== address.toLowerCase()) } : { ...l, contacts: l.contacts.filter((c) => !same(c.name)) }))),
    });
  };

  if (done) {
    return (
      <p className="mt-2 text-[11px] text-[var(--good)]" role="status">
        {done.note}{' '}
        <button type="button" className="font-medium underline" onClick={() => void done.undo().then(() => setDone(null))}>
          Undo
        </button>
      </p>
    );
  }
  if (asking) {
    return (
      <div className="mt-2 rounded-lg border border-[var(--border)] bg-[var(--surface-2)] p-2.5 text-xs">
        <p>
          Is <strong className="break-all font-mono">{address}</strong> really {asking === 'contact' ? `${name}’s address` : 'someone you know'}? Unmask will remember it as the real one.
        </p>
        {!verified && <p className="mt-1 text-[11px] text-[var(--warn)]">This email isn’t verified, so check the address letter by letter.</p>}
        {locked && (
          <input type="password" inputMode="numeric" autoComplete="off" aria-label="Family PIN" placeholder="Family PIN" value={pin} onChange={(e) => setPin(e.target.value)} className="mt-2 w-32 rounded-md border border-[var(--border)] bg-[var(--surface)] px-2 py-1" />
        )}
        {problem && <p className="mt-1.5 text-[11px] text-[var(--bad)]" role="alert">{problem}</p>}
        <div className="mt-2 flex gap-1.5">
          <Button variant="primary" onClick={() => void add(asking)}>Yes, remember it</Button>
          <Button variant="ghost" onClick={() => { setAsking(null); setProblem(null); }}>Cancel</Button>
        </div>
      </div>
    );
  }
  return (
    <div className="mt-2 flex flex-wrap gap-1.5">
      <Button onClick={() => setAsking('trusted')}>
        <Icon name="shield" className="h-3.5 w-3.5" /> Trust this address
      </Button>
      {name && (
        <Button onClick={() => setAsking('contact')}>
          <Icon name="key" className="h-3.5 w-3.5" /> This is really “{name.length > 22 ? `${name.slice(0, 22)}…` : name}”
        </Button>
      )}
    </div>
  );
}
