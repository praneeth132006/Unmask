import { useEffect, useRef, useState } from 'react';
import { EMPTY_PROTECTION, mergeProtection, sanitizeProtection, suggestTrusted, type ProtectionList } from '../../analyzers/protection';
import { EMPTY_HISTORY, type SenderHistory } from '../../analyzers/history';
import { loadHistory } from '../../lib/historyStore';
import { isEmptyProtection, loadManagedProtection, loadOwnProtection, onProtectionChanged, updateProtection } from '../../lib/protectionStore';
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
export function ProtectionPanel() {
  const [list, setList] = useState<ProtectionList>(EMPTY_PROTECTION);
  const [note, setNote] = useState<string | null>(null);
  const [trustedValue, setTrustedValue] = useState('');
  const fileRef = useRef<HTMLInputElement>(null);

  const [history, setHistory] = useState<SenderHistory>(EMPTY_HISTORY);
  const [managed, setManaged] = useState<ProtectionList>(EMPTY_PROTECTION);

  useEffect(() => {
    void loadOwnProtection().then(setList);
    void loadManagedProtection().then(setManaged);
    void loadHistory().then(setHistory);
    return onProtectionChanged(() => void loadOwnProtection().then(setList));
  }, []);

  const suggestions = suggestTrusted(history, mergeProtection(list, managed));
  const trust = (addresses: string[]) => void update((l) => sanitizeProtection({ ...l, trusted: [...l.trusted, ...addresses] }));

  const update = async (change: (l: ProtectionList) => ProtectionList) => setList(await updateProtection(change));

  const exportFile = () => {
    const blob = new Blob([JSON.stringify({ ...list, exportedBy: 'Unmask' }, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = Object.assign(document.createElement('a'), { href: url, download: 'unmask-protection.json' });
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 5000);
    setNote('Saved unmask-protection.json. Send it to family or teammates and they import it here.');
  };

  /** The list in the shape Google Admin's "Policy for extensions" box expects (each policy wrapped in "Value"). */
  const copyForAdmin = async () => {
    const policy = { protectionList: { Value: { ...list, label: list.label ?? 'Your organisation' } } };
    try {
      await navigator.clipboard.writeText(JSON.stringify(policy, null, 2));
      setNote('Copied. Paste it into Google Admin → Apps & extensions → Unmask → Policy for extensions. For other consoles, see the teams guide.');
    } catch {
      setNote('Couldn’t copy. Use Export list instead; the teams guide shows how to use the file.');
    }
  };

  const importFile = async (file: File) => {
    try {
      if (file.size > 1_000_000) throw new Error('too large');
      const incoming = sanitizeProtection(JSON.parse(await file.text()));
      const total = incoming.brands.length + incoming.contacts.length + incoming.trusted.length;
      if (!total) throw new Error('empty');
      await update((l) => mergeProtection(l, incoming));
      setNote(`Added ${incoming.label ? `“${incoming.label}”: ` : ''}${incoming.brands.length} brands, ${incoming.contacts.length} people, ${incoming.trusted.length} trusted senders. Nothing already on your list was removed.`);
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
              <Row key={b.name + i} title={b.name} sub={b.domains.join(', ')} onRemove={() => void update((l) => ({ ...l, brands: l.brands.filter((x) => x.name !== b.name) }))} />
            ))}
          </ul>
          <AddPair
            namePlaceholder="Name, e.g. HDFC Bank"
            valuePlaceholder="Domains, e.g. hdfcbank.com"
            onAdd={(name, domains) => {
              const next = (l: ProtectionList) => sanitizeProtection({ ...l, brands: [...l.brands, { name, domains }] });
              if (next(list).brands.length === list.brands.length) return 'Add at least one domain like hdfcbank.com.';
              void update(next);
              return null;
            }}
          />
        </div>

        <div className="border-t border-[var(--border)] pt-3">
          <div className="text-xs font-semibold">People who might be impersonated</div>
          <p className="text-[11px] text-[var(--text-3)]">Your boss, your accountant, a parent. Add every address they really write from.</p>
          <ul className="divide-y divide-[var(--border)]">
            {list.contacts.map((c, i) => (
              <Row key={c.name + i} title={c.name} sub={c.addresses.join(', ')} onRemove={() => void update((l) => ({ ...l, contacts: l.contacts.filter((x) => x.name !== c.name) }))} />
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
              <Row key={t} title={t} sub={t.includes('@') ? 'this address' : 'everyone at this domain'} onRemove={() => void update((l) => ({ ...l, trusted: l.trusted.filter((x) => x !== t) }))} />
            ))}
          </ul>
          <form
            className="mt-1.5 flex gap-1.5"
            onSubmit={(e) => {
              e.preventDefault();
              void update((l) => sanitizeProtection({ ...l, trusted: [...l.trusted, ...split(trustedValue)] }));
              setTrustedValue('');
            }}
          >
            <input className={input} value={trustedValue} onChange={(e) => setTrustedValue(e.target.value)} aria-label="Address or domain to trust" placeholder="anna@acme.com or acme.com" />
            <Button type="submit" disabled={!trustedValue.trim()}>
              Add
            </Button>
          </form>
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
            <Button onClick={() => void copyForAdmin()} disabled={!list.brands.length && !list.contacts.length && !list.trusted.length} title="Copy the list as a policy an IT admin can push to every browser">
              <Icon name="shield" className="h-3.5 w-3.5" /> Copy for IT admin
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
          {note && <p role="status" className="mt-1.5 text-[11px] text-[var(--text-2)]">{note}</p>}
        </div>
      </Card>
    </>
  );
}
