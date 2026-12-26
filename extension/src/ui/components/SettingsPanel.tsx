import { languageModel } from '../../lib/onDeviceAi';
import { requestLoginGuard } from '../../lib/loginGuardSetup';
import { FamilySettings, SettingsLock } from './FamilySettings';
import { browser } from 'wxt/browser';
import { useEffect, useState, type ReactNode } from 'react';
import { deleteSaved } from '../../lib/deleteAll';
import { isLocked, patchSettings, serviceOff, setLookups, type Settings } from '../../lib/settings';
import { clearHistory, historySize, loadHistory } from '../../lib/historyStore';
import { Button, Card } from './ui';
import { Icon } from './Icon';
import { SERVICES, ServiceSetup, type Service } from './ServiceSetup';
import { ProtectionPanel } from './ProtectionPanel';

function ServiceRow({ service, settings, onChange }: { service: Service; settings: Settings; onChange: (s: Settings) => void }) {
  const info = SERVICES[service];
  const connected = Boolean(settings[info.field]);
  const [open, setOpen] = useState(false);

  return (
    <div className="py-2.5 first:pt-0 last:pb-0">
      <div className="flex items-center justify-between gap-2">
        <div className="min-w-0">
          <div className="flex items-center gap-1.5 text-[13px] font-semibold">
            {info.name}
            {connected ? (
              <span className="inline-flex items-center gap-0.5 rounded-md bg-[var(--good-soft)] px-1.5 py-0.5 text-[10px] font-semibold text-[var(--good)]">
                <Icon name="check" className="h-3 w-3" /> Connected
              </span>
            ) : (
              <span className="rounded-md bg-[var(--surface-2)] px-1.5 py-0.5 text-[10px] font-semibold text-[var(--text-3)]">Not set up</span>
            )}
          </div>
          <p className="mt-0.5 text-[11px] text-[var(--text-3)]">{info.what}</p>
        </div>
        <div className="flex shrink-0 gap-1">
          {connected && (
            <Button
              variant="ghost"
              onClick={async () => {
                onChange(await patchSettings({ [info.field]: '' }));
              }}
            >
              Remove
            </Button>
          )}
          <Button variant={connected ? 'secondary' : 'primary'} onClick={() => setOpen((o) => !o)}>
            {open ? 'Close' : connected ? 'Change' : 'Set up'}
          </Button>
        </div>
      </div>
      {open && (
        <div className="mt-2.5">
          <ServiceSetup
            compact
            service={service}
            settings={settings}
            onSaved={(s) => {
              onChange(s);
              setOpen(false);
            }}
          />
        </div>
      )}
    </div>
  );
}

/** One on/off setting with a title and a one-line explanation. */
export function Toggle({ checked, onChange, title, locked = false, children }: { checked: boolean; onChange: (v: boolean) => void; title: string; /** Fixed by the organisation. */ locked?: boolean; children: ReactNode }) {
  return (
    <label className="flex cursor-pointer items-start gap-2.5 py-2.5 text-xs first:pt-0 last:pb-0">
      <input type="checkbox" className="mt-0.5 accent-[var(--accent)]" checked={checked} disabled={locked} onChange={(e) => onChange(e.target.checked)} />
      <span>
        <span className="font-semibold text-[var(--text)]">{title}</span>
        {locked && <span className="ml-1.5 rounded-md bg-[var(--surface-2)] px-1.5 py-0.5 text-[10px] font-semibold text-[var(--text-2)]">Set by your organisation</span>}
        <span className="mt-0.5 block text-[11px] text-[var(--text-3)]">{children}</span>
      </span>
    </label>
  );
}

/** A settings section that shows its state while closed. */
function Section({ title, state, open = false, id, children }: { title: string; state: string; open?: boolean; id?: string; children: ReactNode }) {
  return (
    <details open={open} id={id} className="group mt-2.5 rounded-2xl border border-[var(--border)] bg-[var(--surface)] shadow-[var(--shadow)]">
      <summary className="flex cursor-pointer select-none items-center gap-2 rounded-2xl px-3.5 py-3 text-[13px] font-semibold [&::-webkit-details-marker]:hidden">
        <h3 className="mr-auto">{title}</h3>
        <span className="text-[11px] font-normal text-[var(--text-2)]">{state}</span>
        <Icon name="chevron" className="h-3.5 w-3.5 text-[var(--text-3)] transition-transform group-open:rotate-90" />
      </summary>
      <div className="px-2 pb-2.5">{children}</div>
    </details>
  );
}

function HistoryRow() {
  const [count, setCount] = useState<number | null>(null);
  useEffect(() => {
    void loadHistory().then((h) => setCount(historySize(h)));
  }, []);
  return (
    <div className="flex items-center justify-between gap-2 pt-2.5 text-[11px] text-[var(--text-3)]">
      <span>{count === null ? '…' : `${count} sender${count === 1 ? '' : 's'} remembered on this device`}</span>
      <Button
        variant="ghost"
        disabled={!count}
        onClick={async () => {
          await clearHistory();
          setCount(0);
        }}
      >
        Forget all
      </Button>
    </div>
  );
}

/** Delete what Unmask remembers, or everything it keeps, after a second click. */
function DeleteRow() {
  const [asking, setAsking] = useState<'' | 'learned' | 'all'>('');
  const [done, setDone] = useState(false);
  const run = async (all: boolean) => {
    await deleteSaved(all);
    if (all) location.reload();
    setAsking('');
    setDone(true);
  };
  return (
    <div className="pt-2.5 text-[11px] text-[var(--text-2)]">
      {asking ? (
        <>
          <p>{asking === 'all' ? 'This deletes everything, including your settings, keys, family PIN and protection list. It can’t be undone.' : 'This deletes who emailed you, recent results and all counts, including the yearly recap. It can’t be undone.'}</p>
          <div className="mt-1.5 flex gap-1.5">
            <Button variant="primary" onClick={() => void run(asking === 'all')}>Delete</Button>
            <Button variant="ghost" onClick={() => setAsking('')}>Cancel</Button>
          </div>
        </>
      ) : (
        <div className="flex flex-wrap items-center gap-1.5">
          <span className="mr-auto" role="status">{done ? 'Deleted.' : 'Everything Unmask keeps is in this browser.'}</span>
          <Button variant="ghost" onClick={() => setAsking('learned')}>Delete what it remembers</Button>
          <Button variant="ghost" onClick={() => setAsking('all')}>Delete everything</Button>
        </div>
      )}
    </div>
  );
}

export function SettingsPanel({ settings, onClose, onSaved }: { settings: Settings; onClose: () => void; onSaved: (s: Settings) => void }) {
  const [unlocked, setUnlocked] = useState(false);
  const update = async (patch: Partial<Settings>) => {
    onSaved(await patchSettings(patch));
  };
  const header = (
    <div className="mb-3 flex items-center gap-1">
      <Button variant="ghost" className="!px-1.5" onClick={onClose} aria-label="Back">
        <Icon name="back" />
      </Button>
      <h2 className="text-[15px] font-semibold">Settings</h2>
    </div>
  );
  if (settings.familyMode && settings.familyPinHash && !unlocked) {
    return (
      <div>
        {header}
        <SettingsLock settings={settings} onUnlock={() => setUnlocked(true)} onReset={() => update({ familyPinHash: '', familyPinSalt: '', familyRecoveryHash: '' })} />
      </div>
    );
  }

  return (
    <div>
      {header}

      <Card className="!bg-[var(--accent-soft)] !border-[var(--accent-border)]">
        <p className="text-xs text-[var(--text-2)]">
          <strong className="text-[var(--text)]">Unmask works without any setup.</strong> Every check on the Summary runs inside your browser. Changes save as you make them.
        </p>
      </Card>

      <Section title="Protection inside your mailbox" open state={(['gmailBanner','clickProtection','inboxBadges','peekButtons','scanInbox'] as const).every((k) => settings[k]) ? 'All on' : (['gmailBanner','clickProtection','inboxBadges','peekButtons','scanInbox'] as const).some((k) => settings[k]) ? 'Partly on' : 'Off'}>
      <Card className="divide-y divide-[var(--border)]">
        <Toggle locked={isLocked(settings, 'peekButtons')} checked={settings.peekButtons} onChange={(v) => void update({ peekButtons: v })} title="Peek button in the inbox">
          Check an email from the inbox list without opening it, so its trackers never fire. Gmail only.
        </Toggle>
        <Toggle locked={isLocked(settings, 'scanInbox')} checked={settings.scanInbox} onChange={(v) => void update({ scanInbox: v })} title="Check new emails before I open them">
          Unmask checks up to 15 unread emails in the list you're looking at and marks the risky ones before you open them. Downloads each email's source from Gmail, like Peek; images and trackers never load. Gmail only.
        </Toggle>
        <Toggle locked={isLocked(settings, 'gmailBanner')} checked={settings.gmailBanner} onChange={(v) => void update({ gmailBanner: v })} title="Warning banner on risky emails">
          A red or amber banner above the email with the main reasons, without opening this panel.
        </Toggle>
        <Toggle locked={isLocked(settings, 'inboxBadges')} checked={settings.inboxBadges} onChange={(v) => void update({ inboxBadges: v })} title="Risk badges in the inbox list">
          Marks risky senders in the email list before you open anything. Gmail only.
        </Toggle>
        <Toggle locked={isLocked(settings, 'clickProtection')} checked={settings.clickProtection} onChange={(v) => void update({ clickProtection: v })} title="Check before risky links and replies">
          Shows “Wait, this goes to …” before a risky link opens, and warns when Reply would go to a different address.
        </Toggle>
      </Card>

      <Card>
        <Toggle
          locked={isLocked(settings, 'loginGuard')}
          checked={settings.loginGuard}
          onChange={(v) => void (async () => {
            if (v && !(await requestLoginGuard())) return;
            await update({ loginGuard: v });
          })()}
          title="Warn on fake sign-in pages on any website"
        >
          When a page with a password box pretends to be PayPal, Microsoft, your bank or another brand it isn’t, Unmask warns you before you type. Needs access to the sites you visit; the page is checked on this device and nothing is sent.
        </Toggle>
      </Card>

      </Section>

      <Section title="Family mode" state={settings.familyMode ? (settings.helperName ? `On, with ${settings.helperName}` : 'On') : 'Off'}>
      <FamilySettings settings={settings} update={update} />

      </Section>

      <Section title="People and companies I trust" id="unmask-trust" state="Your protection list">
        <ProtectionPanel settings={settings} onSettings={onSaved} />
      </Section>

      <Section title="Appearance and reading" state={[settings.largeText && 'Larger text', settings.simpleMode && 'Simple'].filter(Boolean).join(', ') || 'Standard'}>
      <Card>
        <div className="flex rounded-lg bg-[var(--surface-2)] p-0.5" role="radiogroup" aria-label="Theme">
          {(
            [
              ['system', 'System', 'monitor'],
              ['light', 'Light', 'sun'],
              ['dark', 'Dark', 'moon'],
            ] as const
          ).map(([value, label, icon]) => (
            <button
              key={value}
              type="button"
              role="radio"
              aria-checked={settings.theme === value}
              onClick={() => void update({ theme: value })}
              className={`flex flex-1 items-center justify-center gap-1.5 rounded-md px-2 py-1.5 text-xs font-medium transition-colors ${
                settings.theme === value ? 'bg-[var(--surface)] text-[var(--text)] shadow-[var(--shadow)]' : 'text-[var(--text-2)] hover:text-[var(--text)]'
              }`}
            >
              <Icon name={icon} className="h-3.5 w-3.5" /> {label}
            </button>
          ))}
        </div>
        <p className="mt-1.5 text-[11px] text-[var(--text-3)]">System follows your computer’s light or dark setting. Also switchable from the header.</p>
        <div className="mt-3 border-t border-[var(--border)] pt-3">
          <Toggle locked={isLocked(settings, 'largeText')} checked={settings.largeText} onChange={(v) => void update({ largeText: v })} title="Larger text">
            Makes the panel, the warnings inside your mailbox and Unmask’s pages about a third bigger.
          </Toggle>
        </div>
        <div className="mt-3 border-t border-[var(--border)] pt-3">
          <Toggle locked={isLocked(settings, 'simpleMode')} checked={settings.simpleMode} onChange={(v) => void update({ simpleMode: v })} title="Simple mode: plain words first">
            Shows the verdict, the reasons in everyday words and what to do. Everything technical waits behind “Show expert details”.
          </Toggle>
        </div>
      </Card>

      </Section>

      <Section title="Privacy" state={settings.autoDomainAge || settings.domainIntel || settings.ipIntel || settings.scamRadar ? 'Some lookups on' : 'Works offline'}>
      <Card className="divide-y divide-[var(--border)]">
        <Toggle
          locked={(['scamRadar', 'autoDomainAge', 'domainIntel', 'ipIntel'] as const).some((k) => isLocked(settings, k))}
          checked={!settings.scamRadar && !settings.autoDomainAge && !settings.domainIntel && !settings.ipIntel}
          onChange={(v) => void (v ? setLookups({ autoDomainAge: false, domainIntel: false, ipIntel: false }).then(() => patchSettings({ scamRadar: false })) : setLookups({ autoDomainAge: true, domainIntel: true }).then(() => patchSettings({ scamRadar: true }))).then(onSaved)}
          title="Work offline: send and fetch nothing by itself"
        >
          Turns off every automatic lookup below. Unmask then goes online only when you press a button that says so.
        </Toggle>
        <Toggle locked={isLocked(settings, 'senderHistory')} checked={settings.senderHistory} onChange={(v) => void update({ senderHistory: v })} title="Remember who emails me">
          Powers “first contact” warnings and spots impostors using a contact’s name. The list stays in this browser and is never uploaded.
        </Toggle>
        <HistoryRow />
        <Toggle locked={isLocked(settings, 'scamRadar')} checked={settings.scamRadar} onChange={(v) => void update({ scamRadar: v })} title="Scam radar: warn about scams others reported">
          Downloads a list of anonymous scam fingerprints from the Unmask website a few times a day and compares emails with it on this device. Nothing about your email is sent. Reporting a scam yourself is a separate button on risky emails.
        </Toggle>
        <Toggle locked={isLocked(settings, 'autoDomainAge')} checked={settings.autoDomainAge} onChange={(v) => void setLookups({ autoDomainAge: v }).then(onSaved)} title="Check how old the sender’s domain is">
          New domains are a strong phishing sign. Sends only the domain name (for example example.com) to rdap.org, the public domain registry lookup.
        </Toggle>
        <Toggle locked={isLocked(settings, 'domainIntel')} checked={settings.domainIntel} onChange={(v) => void setLookups({ domainIntel: v }).then(onSaved)} title="Check certificate history and mail records">
          Spots brand-new TLS certificates and domains with no mail server. Sends only domain names to crt.sh (Certificate Transparency) and dns.google (public DNS).
        </Toggle>
        <Toggle locked={isLocked(settings, 'ipIntel')} checked={settings.ipIntel} onChange={(v) => void setLookups({ ipIntel: v }).then(onSaved)} title="Check who runs the sending server">
          Spots mail sent from home connections and rented servers. Sends the sending server’s IP address (from the email’s delivery path, not yours) to dns.google.
        </Toggle>
        <DeleteRow />
        {languageModel() && (
          <Toggle locked={isLocked(settings, 'onDeviceAi')} checked={settings.onDeviceAi} onChange={(v) => void update({ onDeviceAi: v })} title="Let Chrome’s on-device AI read emails">
            Chrome’s built-in model (Gemini Nano) reads the email on this computer: what it asks you to do, and why the verdict fits, in plain words. Nothing is sent anywhere. Needs desktop Chrome with enough memory, and a one-time model download by Chrome.
          </Toggle>
        )}
      </Card>

      </Section>

      <Section title="Scanning services" state={`${(['vtApiKey', 'urlscanApiKey', 'hybridApiKey', 'abuseChKey'] as const).filter((k) => settings[k]).length} of 4 connected`}>
        <p className="mb-2 px-1.5 text-[11px] text-[var(--text-3)]">Optional extra checks. They run only when you press their button.</p>
      <Card className="divide-y divide-[var(--border)]">
        {!serviceOff(settings, 'virustotal') && <ServiceRow service="virustotal" settings={settings} onChange={onSaved} />}
        {!serviceOff(settings, 'urlscan') && <ServiceRow service="urlscan" settings={settings} onChange={onSaved} />}
        {!serviceOff(settings, 'hybrid') && <ServiceRow service="hybrid" settings={settings} onChange={onSaved} />}
        {!serviceOff(settings, 'abusech') && <ServiceRow service="abusech" settings={settings} onChange={onSaved} />}
      </Card>

      {settings.urlscanApiKey && (
        <p className="mt-1.5 px-1 text-[11px] text-[var(--text-3)]">
          Sandbox scans are always <strong className="text-[var(--text-2)]">private</strong>: only your key can see the result and screenshot. They never appear in urlscan.io’s public feed or search, or in urlscan Pro for its partners. Free plan: 50 a day.
        </p>
      )}

        <Card className="mt-2.5">
          <div className="text-[13px] font-semibold">Redirect tracing</div>
          <p className="mt-0.5 text-[11px] text-[var(--text-3)]">How the <em>Trace redirects</em> button follows a link.</p>
          <div className="mt-2 space-y-1.5">
            {(
              [
                ['builtin', 'Inside Unmask (recommended)', 'One click, no setup. Runs in the background without cookies; the website sees your IP address.'],
                ['server', 'My own server', 'Your self-hosted Unmask server makes the requests instead (pnpm backend or Vercel).'],
              ] as const
            ).map(([value, label, hint]) => (
              <label key={value} className="flex cursor-pointer items-start gap-2 text-xs">
                <input type="radio" name="traceMode" className="mt-0.5 accent-[var(--accent)]" checked={settings.traceMode === value} onChange={() => void update({ traceMode: value })} />
                <span>
                  <span className="font-medium text-[var(--text)]">{label}</span>
                  <span className="block text-[11px] text-[var(--text-3)]">{hint}</span>
                </span>
              </label>
            ))}
          </div>
          {settings.traceMode === 'server' && (
            <div className="mt-3 border-t border-[var(--border)] pt-3">
              <ServiceRow service="backend" settings={settings} onChange={onSaved} />
            </div>
          )}
        </Card>
      </Section>

      <p className="mt-5 text-center text-[11px] text-[var(--text-3)]">
        Unmask {browser.runtime.getManifest?.().version ?? ''} ·{' '}
        Keys never leave this browser except to the service they belong to.{' '}
        <a className="underline" href="https://praneeth132006.github.io/Unmask/guide.html" target="_blank" rel="noreferrer">
          User guide
        </a>
        {' · '}
        <a className="underline" href="https://github.com/sponsors/praneeth132006" target="_blank" rel="noreferrer">
          Support Unmask
        </a>
      </p>
    </div>
  );
}
