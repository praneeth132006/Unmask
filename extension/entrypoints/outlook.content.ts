import { recordStat } from '../src/lib/statsStore';
import { defineContentScript } from 'wxt/utils/define-content-script';
import { browser } from 'wxt/browser';
import type { FetchRawResponse, OpenPanelRequest } from '../src/lib/messages';
import { startBridge, type BridgeRuntime } from '../src/lib/gmailBridge';
import { analyzeInPage } from '../src/lib/remoteAnalyze';
import { loadHistory, rememberSender } from '../src/lib/historyStore';
import { loadProtection, PROTECTION_KEY } from '../src/lib/protectionStore';
import { loadRadar } from '../src/lib/radarStore';
import { previewLink } from '../src/lib/previewClient';
import { DEFAULT_SETTINGS, loadSettings, serviceOff, SETTINGS_KEY, type Settings } from '../src/lib/settings';
import { isPrivateWindow } from '../src/lib/privateWindow';
import { logFamilyEvent } from '../src/lib/familyLog';
import { startProtection } from '../src/lib/gmailProtect';
import { buildOutlookRaw, OUTLOOK_SITE, readOutlookState, reportInOutlook } from '../src/lib/outlookDom';
import type { StoredVerdict } from '../src/lib/protect';

const VERDICTS_KEY = 'unmask:verdicts';
const DISMISSED_KEY = 'unmask:dismissed';

/**
 * Runs inside Outlook on the web. Same job as the Gmail script, but Outlook
 * doesn't expose the original message source, so the email is rebuilt from
 * the page (see outlookDom.ts). Nothing leaves the browser.
 */
export default defineContentScript({
  matches: ['https://outlook.live.com/*', 'https://outlook.office.com/*', 'https://outlook.office365.com/*', 'https://outlook.cloud.microsoft/*'],
  runAt: 'document_idle',
  main(ctx) {
    const fetchRaw = async (ref: Parameters<typeof buildOutlookRaw>[1]): Promise<FetchRawResponse> => {
      const raw = buildOutlookRaw(document, ref);
      return raw
        ? { ok: true, raw, via: 'Outlook page' }
        : { ok: false, error: 'Outlook closed or changed the message. Open it again, or use … → View → View message source and paste it into Unmask.' };
    };
    const readState = () => readOutlookState(document);

    startBridge({
      runtime: () => browser.runtime as unknown as BridgeRuntime,
      doc: document,
      win: window,
      readState,
      fetchRaw,
      reportPhishing: async () => reportInOutlook(document),
      onReport: (ref, report) => protection.update(ref, report),
      onInvalidated: (cb) => ctx.onInvalidated(cb),
    });

    let settings: Settings = DEFAULT_SETTINGS;
    const protection = startProtection({
      site: OUTLOOK_SITE,
      doc: document,
      win: window,
      readState,
      fetchRaw,
      analyze: analyzeInPage,
      settings: () => settings,
      loadHistory,
      loadProtection,
      loadRadar,
      rememberSender,
      loadVerdicts: async () => ((await browser.storage.local.get(VERDICTS_KEY))[VERDICTS_KEY] as Record<string, StoredVerdict> | undefined) ?? {},
      // A private window leaves nothing behind in the normal profile.
      saveVerdicts: (v) => (isPrivateWindow() ? Promise.resolve() : browser.storage.local.set({ [VERDICTS_KEY]: v })),
      loadDismissed: async () => ((await browser.storage.local.get(DISMISSED_KEY))[DISMISSED_KEY] as string[] | undefined) ?? [],
      saveDismissed: (keys) => (isPrivateWindow() ? Promise.resolve() : browser.storage.local.set({ [DISMISSED_KEY]: keys })),
      openPanel: () => void browser.runtime.sendMessage({ type: 'unmask:open-panel' } satisfies OpenPanelRequest).catch(() => {}),
      previewLink,
      canPreview: () => settings.canPreview && !serviceOff(settings, 'urlscan'),
      onEvent: (e) => void recordStat(e),
      onFamilyEvent: (what, report) => { if (!isPrivateWindow()) void logFamilyEvent(what, report); },
    });
    const onStorage = (changes: Record<string, { newValue?: unknown }>, area: string) => {
      const managed = area === 'managed';
      if (managed || (area === 'local' && changes[SETTINGS_KEY])) {
        void loadSettings({ withKeys: false }).then((now) => { settings = now; void protection.scan(); });
      }
      if (managed || (area === 'local' && changes[PROTECTION_KEY])) protection.recheck();
    };
    void loadSettings({ withKeys: false }).then((s) => {
      settings = s;
      void protection.scan();
    });
    browser.storage.onChanged.addListener(onStorage);
    ctx.onInvalidated(() => {
      protection.stop();
      try {
        browser.storage.onChanged.removeListener(onStorage);
      } catch {
        // the extension context is already gone
      }
    });
  },
});
