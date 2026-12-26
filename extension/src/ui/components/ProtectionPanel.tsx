import { useEffect, useRef, useState } from 'react';
import { EMPTY_PROTECTION, MAX_BRANDS, MAX_PEOPLE, mergeProtection, parseSupplierRows, sanitizeProtection, suggestTrusted, withManaged, withoutManaged, type ProtectionList } from '../../analyzers/protection';
import { EMPTY_HISTORY, type SenderHistory } from '../../analyzers/history';
import { loadHistory } from '../../lib/historyStore';
import { isEmptyProtection, loadOwnProtection, onProtectionChanged, readManagedList, updateProtection } from '../../lib/protectionStore';
import { patchSettings, type Settings } from '../../lib/settings';
import { readSetupFile, setupFile, type FamilySetup } from '../../lib/setupFile';
import { ADMIN_FORMATS, adminFile, type AdminFormat } from '../../lib/adminFormats';
import { Button, Card } from './ui';
import { Icon } from './Icon';

const input = 'w-full rounded-lg border border-[var(--border)] bg-[var(--surface)] px-2 py-1.5 text-xs text-[var(--text)] placeholder:text-[var(--text-3)] focus:border-[var(--accent)] focus:outline-none';
const split = (s: string) => s.split(/[\s,;]+/).map((x) => x.trim()).filter(Boolean);

function Row({ title, sub, onRemove }: { title: string; sub: string; onRemove: () => void }) {
  return (
    <li className="flex items-start justify-between gap-2 py-1.5 text-xs">
      <div className="min-w-0">
        <div className="font-medium text-[var(--text)]">{title}</div>
        <div className="break-all font-mono text-[10.5px] text-[var(--text-3)]">{sub}</div>
      </div>
      <button type="button" className="shrink-0 rounded p-0.5 text-[var(--text-3)] hover:text-[var(--bad)]" aria-label={`Remove ${title}`} onClick={onRemove}>
        <Icon name="close" className="h-3.5 w-3.5" />
      </button>
    </li>
  );
}

function AddPair({ namePlaceholder, valuePlaceholder, onAdd }: { namePlaceholder: string; valuePlaceholder: string; onAdd: (name: string, values: string[]) => string | null }) {
  const [name, setName] = useState('');
  const [value, setValue] = useState('');
  const [error, setError] = useState<string | null>(null);
  return (
    <form
      className="mt-1.5 space-y-1.5"
      onSubmit={(e) => {
        e.preventDefault();
        const err = onAdd(name.trim(), split(value));
        setError(err);
        if (!err) {
          setName('');
          setValue('');
        }
      }}
    >
      <input className={input} value={name} onChange={(e) => setName(e.target.value)} aria-label={namePlaceholder} placeholder={namePlaceholder} />
      <div className="flex gap-1.5">
        <input className={input} value={value} onChange={(e) => setValue(e.target.value)} aria-label={valuePlaceholder} placeholder={valuePlaceholder} />
        <Button type="submit" disabled={!name.trim() || !value.trim()}>
          Add
        </Button>
      </div>
      {error && <p role="alert" className="text-[11px] text-[var(--bad)]">{error}</p>}
    </form>
  );
}

/** Settings section: protected brands and people, trusted senders, and sharing the list as a file. */
export function ProtectionPanel({ settings, onSettings }: { settings?: Settings; onSettings?: (s: Settings) => void } = {}) {
  const [list, setList] = useState<ProtectionList>(EMPTY_PROTECTION);
  const [note, setNote] = useState<string | null>(null);
  const [trustedValue, setTrustedValue] = useState('');
  const fileRef = useRef<HTMLInputElement>(null);

  const [history, setHistory] = useState<SenderHistory>(EMPTY_HISTORY);
  const [managed, setManaged] = useState<ProtectionList>(EMPTY_PROTECTION);
  const [problems, setProblems] = useState<string[]>([]);
  /** A family set-up read from a file, waiting for a yes. */
  const [setup, setSetup] = useState<FamilySetup | null>(null);
  const [withFamily, setWithFamily] = useState(true);
  const [undo, setUndo] = useState<{ what: string; back: () => void } | null>(null);
  const [rows, setRows] = useState('');
  const [trustError, setTrustError] = useState(false);

  useEffect(() => {
    void loadOwnProtection().then(setList);
    void readManagedList().then((m) => { setManaged(m.list); setProblems(m.problems); });
    void loadHistory().then(setHistory);
    return onProtectionChanged(() => void loadOwnProtection().then(setList));
  }, []);

  const preview = rows.trim() ? parseSupplierRows(rows) : null;
  const ownKept = withoutManaged(list, managed);
  const suggestions = suggestTrusted(history, withManaged(list, managed));
  const trust = (addresses: string[]) => void update((l) => sanitizeProtection({ ...l, trusted: [...l.trusted, ...addresses] }));

  const update = async (change: (l: ProtectionList) => ProtectionList) => setList(await updateProtection(change));

  const exportFile = () => {
    const blob = new Blob([setupFile(list, settings?.familyMode && withFamily ? settings : undefined)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = Object.assign(document.createElement('a'), { href: url, download: 'unmask-protection.json' });
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 5000);
    setNote('Saved unmask-protection.json. Send it to family or teammates and they import it here.');
  };

  /** The list the way the chosen management console wants it. */
  const saveForAdmin = (format: AdminFormat) => {
    const text = adminFile(format, { protectionList: { ...list, label: list.label ?? 'Your organisation' } });
    const url = URL.createObjectURL(new Blob([text], { type: 'text/plain' }));
    const a = Object.assign(document.createElement('a'), { href: url, download: ADMIN_FORMATS[format].file });
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 5000);
    setNote(`Saved ${ADMIN_FORMATS[format].file}. The teams guide shows where it goes.`);
  };

  /** Adds a list and says what really changed. */
  const add = async (incoming: ProtectionList): Promise<string> => {
    const before = await loadOwnProtection();
    const after = await updateProtection((l) => mergeProtection(l, incoming));
    setList(after);
    const n = (a: number, one: string, many: string) => `${a} ${a === 1 ? one : many}`;
    const [b, c, t] = [after.brands.length - before.brands.length, after.contacts.length - before.contacts.length, after.trusted.length - before.trusted.length];
    const full = after.brands.length >= MAX_BRANDS || after.contacts.length >= MAX_PEOPLE ? ' The list is full, so some may be missing.' : '';
    if (!b && !c && !t) return JSON.stringify(before) === JSON.stringify(after) ? `Nothing new: all of it was already on your list.${full}` : 'Added new addresses to entries you already had.';
    return `Added ${n(b, 'company', 'companies')}, ${n(c, 'person', 'people')} and ${n(t, 'trusted sender', 'trusted senders')}.${full}`;
  };

  const remove = (change: (l: ProtectionList) => ProtectionList, what: string) => {
    const before = list;
    void update(change);
    setUndo({ what, back: () => { void update((l) => mergeProtection(l, before)); setUndo(null); } });
  };

  const importFile = async (file: File) => {
    try {
      if (file.size > 1_000_000) throw new Error('too large');
      const { list: incoming, setup: family } = readSetupFile(await file.text());
      setSetup(family);
      if (isEmptyProtection(incoming) && !family) return setNote('That file has no companies, people or trusted senders in it.');
      setNote(`${incoming.label ? `“${incoming.label}”: ` : ''}${await add(incoming)}`);
    } catch {
      setNote('That file isn’t an Unmask protection list.');
    }
  };

  return (
    <>
      <Card id="unmask-protection-list" className="space-y-3">
        <p className="text-[11px] text-[var(--text-3)]">
          Tell Unmask who scammers are likely to pretend to be. Anything imitating them gets the strongest warning. Stays in this browser; you can share it as a file.
        </p>

        {undo && <p role="status" className="text-[11px] text-[var(--text-2)]">Removed {undo.what}. <button type="button" className="font-semibold underline" onClick={undo.back}>Undo</button></p>}

        {(problems.length > 0 || (settings?.org?.problems.length ?? 0) > 0) && (
          <div className="rounded-lg border border-[var(--warn-border)] bg-[var(--warn-soft)] p-2.5 text-[11px]">
            <p className="font-semibold">Parts of your organisation’s policy can’t be used</p>
            <ul className="mt-1 list-disc pl-4">{[...problems, ...(settings?.org?.problems ?? [])].slice(0, 8).map((p) => <li key={p}>{p}</li>)}</ul>
          </div>
        )}

        {!isEmptyProtection(managed) && (
          <div className="rounded-lg border border-[var(--accent-border)] bg-[var(--accent-soft)] p-2.5">
            <div className="flex items-center gap-1.5 text-xs font-semibold text-[var(--text)]">
              <Icon name="shield" className="h-3.5 w-3.5" /> From {managed.label ? `“${managed.label}”` : 'your organisation'}
            </div>
            <p className="mt-0.5 text-[11px] text-[var(--text-3)]">Set by your IT administrator for everyone. Used in every check; only they can change it.</p>
            <ul className="mt-1 space-y-0.5 text-[11px] text-[var(--text-2)]">
              {managed.brands.map((b) => (
                <li key={`b-${b.name}`}><span className="font-medium text-[var(--text)]">{b.name}</span> <span className="font-mono text-[10.5px] text-[var(--text-3)]">{b.domains.join(', ')}</span></li>
              ))}
              {managed.contacts.map((c) => (
                <li key={`c-${c.name}`}><span className="font-medium text-[var(--text)]">{c.name}</span> <span className="font-mono text-[10.5px] text-[var(--text-3)]">{c.addresses.join(', ')}</span></li>
              ))}
              {managed.trusted.length > 0 && (
                <li><span className="font-medium text-[var(--text)]">Trusted:</span> <span className="font-mono text-[10.5px] text-[var(--text-3)]">{managed.trusted.join(', ')}</span></li>
              )}
            </ul>
          </div>
        )}

        <div>
          <div className="text-xs font-semibold">Companies you use</div>
          <p className="text-[11px] text-[var(--text-3)]">Your bank, your phone company, your employer’s payroll. Add their real website or email domains.</p>
          <ul className="divide-y divide-[var(--border)]">
            {list.brands.map((b, i) => (
              <Row key={b.name + i} title={b.name} sub={ownKept.brands.includes(b) ? b.domains.join(', ') : `Not used: already set by ${managed.label ?? 'your organisation'}`} onRemove={() => remove((l) => ({ ...l, brands: l.brands.filter((x) => x.name !== b.name) }), b.name)} />
            ))}
          </ul>
          <AddPair
            namePlaceholder="Name, e.g. HDFC Bank"
            valuePlaceholder="Domains, e.g. hdfcbank.com"
            onAdd={(name, domains) => {
              const next = (l: ProtectionList) => sanitizeProtection({ ...l, brands: [...l.brands, { name, domains }] });
              if (next(list).brands.length === list.brands.length) return list.brands.length >= MAX_BRANDS ? 'Your list is full.' : 'Add a website or email domain of its own, like hdfcbank.com. Shared services such as gmail.com don’t work here.';
              void update(next);
              return null;
            }}
          />
          <details className="mt-2 text-[11px]">
            <summary className="cursor-pointer font-medium text-[var(--text-2)]">Add many suppliers from a spreadsheet</summary>
            <p className="mt-1 text-[var(--text-3)]">Copy the name and email columns and paste them here, one supplier per line.</p>
            <textarea className={`${input} mt-1 font-mono`} rows={4} value={rows} onChange={(e) => setRows(e.target.value)} aria-label="Suppliers, one per line" placeholder={'Harbour Print, accounts@harbourprint.co.uk\nNorthside Paper, northsidepaper.com'} />
            {preview && <p className="mt-1 text-[var(--text-2)]">{preview.list.brands.length} companies and {preview.list.contacts.length} people found{preview.skipped.length ? `. Skipped: ${preview.skipped.slice(0, 3).join(' · ')}${preview.skipped.length > 3 ? ` and ${preview.skipped.length - 3} more` : ''}` : ''}.</p>}
            <Button className="mt-1" disabled={!preview || isEmptyProtection(preview.list)} onClick={() => void add(preview!.list).then((m) => { setNote(m); setRows(''); })}>Add them</Button>
          </details>
        </div>

        <div className="border-t border-[var(--border)] pt-3">
          <div className="text-xs font-semibold">People who might be impersonated</div>
          <p className="text-[11px] text-[var(--text-3)]">Your boss, your accountant, a parent. Add every address they really write from.</p>
          <ul className="divide-y divide-[var(--border)]">
            {list.contacts.map((c, i) => (
              <Row key={c.name + i} title={c.name} sub={ownKept.contacts.includes(c) ? c.addresses.join(', ') : `Not used: already set by ${managed.label ?? 'your organisation'}`} onRemove={() => remove((l) => ({ ...l, contacts: l.contacts.filter((x) => x.name !== c.name) }), c.name)} />
            ))}
          </ul>
          <AddPair
            namePlaceholder="Name as it appears, e.g. Rahul Sharma"
            valuePlaceholder="Their real email address(es)"
            onAdd={(name, addresses) => {
              const next = (l: ProtectionList) => sanitizeProtection({ ...l, contacts: [...l.contacts, { name, addresses }] });
              if (next(list).contacts.length === list.contacts.length) return 'Add a valid email address.';
              void update(next);
              return null;
            }}
          />
        </div>

        <div className="border-t border-[var(--border)] pt-3">
          <div className="text-xs font-semibold">Trusted senders</div>
          <p className="text-[11px] text-[var(--text-3)]">Addresses or whole domains you trust. Their verified emails are marked trusted; fakes using their address are flagged.</p>
          <ul className="divide-y divide-[var(--border)]">
            {list.trusted.map((t, i) => (
              <Row key={t} title={t} sub={t.includes('@') ? 'this address' : 'everyone at this domain'} onRemove={() => remove((l) => ({ ...l, trusted: l.trusted.filter((x) => x !== t) }), t)} />
            ))}
          </ul>
          <form
            className="mt-1.5 flex gap-1.5"
            onSubmit={(e) => {
              e.preventDefault();
              const good = sanitizeProtection({ trusted: split(trustedValue) }).trusted;
              setTrustError(!good.length);
              if (!good.length) return;
              trust(good);
              setTrustedValue('');
            }}
          >
            <input className={input} value={trustedValue} onChange={(e) => setTrustedValue(e.target.value)} aria-label="Address or domain to trust" placeholder="anna@acme.com or acme.com" />
            <Button type="submit" disabled={!trustedValue.trim()}>
              Add
            </Button>
          </form>
          {trustError && <p role="alert" className="mt-1 text-[11px] text-[var(--bad)]">Enter an address like name@bank.com, or a company’s own domain like bank.com. A whole mail service such as gmail.com can’t be trusted.</p>}
          {suggestions.length > 0 && (
            <div className="mt-2.5 rounded-lg bg-[var(--surface-2)] p-2.5">
              <div className="flex items-center justify-between gap-2">
                <div className="text-[11px] font-semibold text-[var(--text)]">Suggested from your inbox</div>
                <Button onClick={() => trust(suggestions.map((x) => x.address))}>
                  <Icon name="shield" className="h-3.5 w-3.5" /> Trust all {suggestions.length}
                </Button>
              </div>
              <p className="mt-0.5 text-[11px] text-[var(--text-3)]">People who email you often, whose emails were signed by their own domain, so the address is really theirs.</p>
              <ul className="mt-1 divide-y divide-[var(--border)]">
                {suggestions.map((x) => (
                  <li key={x.address} className="flex items-center justify-between gap-2 py-1.5 text-xs">
                    <div className="min-w-0">
                      <div className="truncate font-medium text-[var(--text)]">{x.name || x.address}</div>
                      <div className="break-all font-mono text-[10.5px] text-[var(--text-3)]">
                        {x.address} · {x.verified} verified email{x.verified === 1 ? '' : 's'}
                      </div>
                    </div>
                    <Button onClick={() => trust([x.address])}>Trust</Button>
                  </li>
                ))}
              </ul>
            </div>
          )}
        </div>

        <div className="border-t border-[var(--border)] pt-3">
          <div className="text-xs font-semibold">Share with family or your team</div>
          <p className="text-[11px] text-[var(--text-3)]">Set the list up once, export it, and import it on every other computer. Importing adds to the list there; it never deletes anything. Have an IT admin? They can push it to everyone:{' '}
            <a className="underline" href="https://praneeth132006.github.io/Unmask/teams.html" target="_blank" rel="noreferrer">teams guide</a>.
          </p>
          <div className="mt-1.5 flex flex-wrap gap-1.5">
            <Button onClick={exportFile} disabled={!list.brands.length && !list.contacts.length && !list.trusted.length}>
              <Icon name="download" className="h-3.5 w-3.5" /> Export list
            </Button>
            <Button onClick={() => fileRef.current?.click()}>
              <Icon name="upload" className="h-3.5 w-3.5" /> Import list
            </Button>
            <input
              ref={fileRef}
              type="file"
              accept=".json,application/json"
              className="hidden"
              onChange={(e) => {
                const f = e.target.files?.[0];
                if (f) void importFile(f);
                e.target.value = '';
              }}
            />
          </div>
          {settings?.familyMode && (
            <label className="mt-2 flex items-center gap-2 text-[11px] text-[var(--text-2)]">
              <input type="checkbox" checked={withFamily} onChange={(e) => setWithFamily(e.target.checked)} /> Include family mode and the helper ({settings.helperName || settings.helperEmail || 'not set'}). The PIN and your keys are never exported.
            </label>
          )}
          {setup && (
            <div className="mt-2 rounded-lg border border-[var(--warn-border)] bg-[var(--warn-soft)] p-2.5 text-xs" role="group" aria-label="Family set-up in this file">
              <p className="font-semibold">This file also turns on family mode.</p>
              <p className="mt-0.5 text-[var(--text-2)]">Questions about risky emails would go to <strong>{setup.helperName || 'the helper'}</strong> at <strong className="break-all">{setup.helperEmail}</strong>{setup.helperPhone ? `, ${setup.helperPhone}` : ''}. Only accept it if you know this person and the address is right.</p>
              <div className="mt-2 flex gap-1.5">
                <Button variant="primary" onClick={() => void patchSettings(setup).then((s) => { onSettings?.(s); setSetup(null); setNote(`Family mode is on, with ${setup.helperName || setup.helperEmail}.`); })}>Turn it on</Button>
                <Button onClick={() => setSetup(null)}>Leave it out</Button>
              </div>
            </div>
          )}
          <details className="mt-2.5 text-[11px]">
            <summary className="cursor-pointer font-medium text-[var(--text-2)]">For IT admins: save as a policy</summary>
            <div className="mt-1.5 flex flex-wrap gap-1.5">
              {(Object.keys(ADMIN_FORMATS) as AdminFormat[]).map((f) => (
                <Button key={f} disabled={isEmptyProtection(list)} onClick={() => saveForAdmin(f)}>{ADMIN_FORMATS[f].label}</Button>
              ))}
            </div>
          </details>
          {note && <p role="status" className="mt-1.5 text-[11px] text-[var(--text-2)]">{note}</p>}
        </div>
      </Card>
    </>
  );
}
