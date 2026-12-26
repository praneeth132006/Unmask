import { browser } from 'wxt/browser';
import { useEffect, useState } from 'react';
import { FAMILY_EVENT_TEXT, loadFamilyLog, type FamilyEvent } from '../../lib/familyLog';
import type { Settings } from '../../lib/settings';
import { afterWrongPin, cleanCode, hashPin, newRecoveryCode, newSalt, pinMatches, validHelper, type PinTries } from '../../lib/family';
import { Button, Card } from './ui';

const INPUT = 'w-full rounded-lg border border-[var(--border-strong)] bg-[var(--surface)] px-2.5 py-1.5 text-xs text-[var(--text)] outline-none focus:border-[var(--accent)]';
const PIN_RE = /^\d{4,8}$/;
const TRIES_KEY = 'unmask:pin-tries';

/** Settings stay locked behind the PIN in family mode, so protection isn't switched off by accident. */
export function SettingsLock({ settings, onUnlock, onReset }: { settings: Settings; onUnlock: () => void; onReset?: () => Promise<void> }) {
  const [pin, setPin] = useState('');
  const [problem, setProblem] = useState('');
  const [forgot, setForgot] = useState(false);
  const tryPin = async () => {
    const tries = (await browser.storage.local.get(TRIES_KEY).catch(() => ({}) as Record<string, unknown>))[TRIES_KEY] as PinTries | undefined;
    if (tries && tries.until > Date.now()) return setProblem(`Too many wrong tries. Try again in ${Math.ceil((tries.until - Date.now()) / 60_000)} minutes.`);
    if (forgot) {
      if (settings.familyRecoveryHash && (await pinMatches(cleanCode(pin), settings.familyPinSalt, settings.familyRecoveryHash))) {
        await onReset?.();
        return onUnlock();
      }
    } else if (await pinMatches(pin, settings.familyPinSalt, settings.familyPinHash)) {
      await browser.storage.local.remove(TRIES_KEY).catch(() => {});
      return onUnlock();
    }
    const next = afterWrongPin(tries, Date.now());
    await browser.storage.local.set({ [TRIES_KEY]: next }).catch(() => {});
    setProblem(next.until ? `Too many wrong tries. Try again in ${Math.ceil((next.until - Date.now()) / 60_000)} minute${next.until - Date.now() > 60_000 ? 's' : ''}.` : forgot ? 'That code isn’t right.' : 'That PIN isn’t right.');
    setPin('');
  };
  return (
    <Card className="mt-2 text-center" aria-label="Settings are locked">
      <p className="text-sm font-semibold">Settings are locked</p>
      <p className="mt-1 text-xs text-[var(--text-2)]">Family mode is on{settings.helperName ? `, set up with ${settings.helperName}` : ''}. Enter the {forgot ? 'recovery code' : 'PIN'} to change anything.</p>
      <form className="mx-auto mt-3 flex max-w-[260px] gap-1.5" onSubmit={(e) => { e.preventDefault(); void tryPin(); }}>
        <input className={INPUT} type={forgot ? 'text' : 'password'} inputMode={forgot ? 'text' : 'numeric'} autoComplete="off" aria-label={forgot ? 'Recovery code' : 'PIN'} value={pin} onChange={(e) => { setPin(e.target.value); setProblem(''); }} />
        <Button type="submit" variant="primary">Unlock</Button>
      </form>
      <p className="mt-1.5 text-xs text-[var(--bad)]" role="alert">{problem}</p>
      {settings.familyRecoveryHash ? (
        <button type="button" className="mt-2 text-xs font-medium text-[var(--accent)] underline" onClick={() => { setForgot(!forgot); setPin(''); setProblem(''); }}>
          {forgot ? 'Use the PIN' : 'Forgot the PIN? Use the recovery code'}
        </button>
      ) : (
        <p className="mt-3 text-[11px] text-[var(--text-3)]">Forgot it? Removing and reinstalling Unmask clears the PIN, along with your settings.</p>
      )}
    </Card>
  );
}

/** What happened lately, for the helper. It sits behind the PIN like the rest of Settings. */
function FamilyLog() {
  const [log, setLog] = useState<FamilyEvent[]>([]);
  useEffect(() => void loadFamilyLog().then(setLog), []);
  return (
    <div className="border-t border-[var(--border)] pt-2.5 text-[11px]">
      <p className="text-xs font-semibold">Lately</p>
      {log.length ? (
        <ul className="mt-1 space-y-1">
          {log.slice(0, 10).map((e) => (
            <li key={`${e.at}${e.what}`}><span className="text-[var(--text-3)]">{new Date(e.at).toLocaleDateString()}</span> {FAMILY_EVENT_TEXT[e.what]} <span className="break-all font-mono text-[10.5px]">{e.from}</span></li>
          ))}
        </ul>
      ) : <p className="mt-0.5 text-[var(--text-3)]">Nothing risky was opened yet. Only the sender and the day are noted, in this browser.</p>}
    </div>
  );
}

/** Family mode: who to ask, and an optional PIN for Settings. */
export function FamilySettings({ settings, update }: { settings: Settings; update: (patch: Partial<Settings>) => Promise<void> }) {
  const [name, setName] = useState(settings.helperName);
  const [email, setEmail] = useState(settings.helperEmail);
  const [phone, setPhone] = useState(settings.helperPhone);
  const [pin, setPin] = useState('');
  const [again, setAgain] = useState('');
  const [code, setCode] = useState('');
  const [msg, setMsg] = useState<string | null>(null);
  const helperOk = validHelper({ name, email });

  return (
    <>
      <Card className="space-y-2.5">
        <label className="flex cursor-pointer items-start gap-2.5">
          <input
            type="checkbox"
            className="mt-0.5 accent-[var(--accent)]"
            checked={settings.familyMode}
            // Turning it on also turns on plain words; turning it off keeps the user's own choice.
            onChange={(e) => void update(e.target.checked ? { familyMode: true, simpleMode: true } : { familyMode: false })}
          />
          <span>
            <span className="block text-[13px] font-semibold">Ask someone I trust before risky emails</span>
            <span className="mt-0.5 block text-[11px] text-[var(--text-3)]">On risky emails there is no “Open anyway” or “Reply anyway”. Instead, an <strong>Ask</strong> button opens a message to your helper with what Unmask found, in your own mail. Nothing goes through Unmask.</span>
          </span>
        </label>
        {settings.familyMode && (
          <div className="space-y-2 border-t border-[var(--border)] pt-2.5">
            <div className="grid grid-cols-2 gap-1.5">
              <input className={INPUT} placeholder="Helper’s name (e.g. Sam)" aria-label="Helper’s name" value={name} onChange={(e) => setName(e.target.value)} />
              <input className={INPUT} placeholder="sam@example.com" type="email" aria-label="Helper’s email" value={email} onChange={(e) => setEmail(e.target.value)} />
              <input className={`${INPUT} col-span-2`} placeholder="Phone (optional), shown on warnings" type="tel" aria-label="Helper’s phone" value={phone} onChange={(e) => setPhone(e.target.value)} />
            </div>
            <Button
              disabled={!helperOk || (name === settings.helperName && email === settings.helperEmail && phone === settings.helperPhone)}
              onClick={async () => {
                await update({ helperName: name.trim(), helperEmail: email.trim(), helperPhone: phone.trim().slice(0, 30) });
                setMsg('Saved. Open a risky email, or “See an example” in the panel, to see what the Ask button looks like.');
              }}
            >
              Save helper
            </Button>
            {!helperOk && email && <p className="text-[11px] text-[var(--warn)]">Enter a full email address.</p>}
            <div className="border-t border-[var(--border)] pt-2.5">
              <p className="text-xs font-semibold">{settings.familyPinHash ? 'Settings are locked with a PIN' : 'Lock Settings with a PIN (optional)'}</p>
              <p className="mt-0.5 text-[11px] text-[var(--text-3)]">So family mode isn’t switched off by accident. 4 to 8 digits, stored only as a fingerprint in this browser. It stops accidents; someone who controls this computer can still remove Unmask.</p>
              <div className="mt-1.5 flex gap-1.5">
                <input className={INPUT} type="password" inputMode="numeric" autoComplete="new-password" aria-label="New PIN" placeholder={settings.familyPinHash ? 'New PIN' : 'PIN'} value={pin} onChange={(e) => setPin(e.target.value)} />
                <input className={INPUT} type="password" inputMode="numeric" autoComplete="new-password" aria-label="Repeat the PIN" placeholder="Again" value={again} onChange={(e) => setAgain(e.target.value)} />
                <Button
                  disabled={!PIN_RE.test(pin) || pin !== again}
                  onClick={async () => {
                    const salt = newSalt();
                    const recovery = newRecoveryCode();
                    await update({ familyPinSalt: salt, familyPinHash: await hashPin(pin, salt), familyRecoveryHash: await hashPin(cleanCode(recovery), salt) });
                    setPin('');
                    setAgain('');
                    setCode(recovery);
                    setMsg('PIN set. Settings will ask for it next time.');
                  }}
                >
                  {settings.familyPinHash ? 'Change PIN' : 'Set PIN'}
                </Button>
                {settings.familyPinHash && (
                  <Button variant="ghost" onClick={async () => { await update({ familyPinHash: '', familyPinSalt: '', familyRecoveryHash: '' }); setCode(''); setMsg('PIN removed.'); }}>
                    Remove
                  </Button>
                )}
              </div>
              {pin && !PIN_RE.test(pin) && <p className="mt-1 text-[11px] text-[var(--warn)]">Use 4 to 8 digits.</p>}
              {PIN_RE.test(pin) && again && pin !== again && <p className="mt-1 text-[11px] text-[var(--warn)]">The two PINs aren’t the same.</p>}
              {code && <p className="mt-1.5 rounded-lg bg-[var(--surface-2)] p-2 text-xs" role="status">Recovery code, shown only now: <strong className="select-all font-mono">{code}</strong>. Write it down and keep it with your helper. It opens Settings if the PIN is forgotten.</p>}
            </div>
            <FamilyLog />
            {msg && <p className="text-[11px] text-[var(--good)]">{msg}</p>}
          </div>
        )}
      </Card>
    </>
  );
}
