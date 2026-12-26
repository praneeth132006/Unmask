/** One file that sets Unmask up on another computer: the protection list and, if wanted, family mode. */
import type { ProtectionList } from '../analyzers/protection';
import { sanitizeProtection } from '../analyzers/protection';
import type { Settings } from './settings';
import { validHelper } from './family';
import { unwrapPolicy } from './policy';

export type FamilySetup = Pick<Settings, 'familyMode' | 'helperName' | 'helperEmail' | 'helperPhone' | 'simpleMode' | 'largeText'>;

export function setupFile(list: ProtectionList, settings?: Settings): string {
  const { familyMode, helperName, helperEmail, helperPhone, simpleMode, largeText } = settings ?? ({} as Settings);
  return JSON.stringify({ ...list, ...(settings ? { setup: { familyMode, helperName, helperEmail, helperPhone, simpleMode, largeText } } : {}), exportedBy: 'Unmask' }, null, 2);
}

/** Never applied without showing the helper's name and address first: a scammer could send such a file too. */
export function readSetupFile(json: string): { list: ProtectionList; setup: FamilySetup | null } {
  const all = JSON.parse(json.replace(/^\ufeff/, '')) as Record<string, unknown>;
  // A file saved for an IT admin holds the same list one level down.
  const o = ((all.protectionList ? unwrapPolicy(all.protectionList) : all) ?? {}) as { setup?: Partial<FamilySetup> };
  const s = o.setup;
  const text = (v: unknown, max: number) => (typeof v === 'string' ? v.trim().slice(0, max) : '');
  const helper = { name: text(s?.helperName, 60), email: text(s?.helperEmail, 200) };
  const ok = !!s && typeof s === 'object' && s.familyMode === true && validHelper(helper);
  return {
    list: sanitizeProtection(o),
    setup: ok ? { familyMode: true, helperName: helper.name, helperEmail: helper.email, helperPhone: text(s.helperPhone, 30), simpleMode: s.simpleMode === true, largeText: s.largeText === true } : null,
  };
}
