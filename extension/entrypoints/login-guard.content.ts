import { defineContentScript } from 'wxt/utils/define-content-script';
import { checkLoginPage, findPasswordBox, isPasswordBox } from '../src/lib/loginGuard';
import { loadTrustedSites, trustSite } from '../src/lib/loginGuardSetup';
import { confirmDialog } from '../src/lib/inpage';

/**
 * Registered at run time, only while "Warn on fake sign-in pages anywhere" is on.
 * Looks for a password box and, if the site pretends to be a brand it isn't,
 * warns before anything is typed. Reads only this page; nothing is sent.
 */
export default defineContentScript({
  matches: ['https://*/*', 'http://*/*'],
  registration: 'runtime',
  allFrames: true,
  async main() {
    if (/(^|\.)(mail\.google\.com|outlook\.(live|office|office365)\.com|outlook\.cloud\.microsoft)$/.test(location.hostname)) return;
    // Kept in the extension's own storage: a page could write "trusted" into its own.
    if ((await loadTrustedSites()).includes(location.hostname)) return;
    let asked = false;
    const look = (box: HTMLInputElement | null) => {
      if (asked || !box) return;
      const form = box.form;
      let formTarget: string | null = null;
      try { formTarget = form?.action ? new URL(form.action, location.href).hostname : null; } catch { formTarget = null; }
      const text = [...document.querySelectorAll('h1, h2, h3, label, button, [role="heading"], img[alt], legend')]
        .slice(0, 60)
        .map((el) => (el instanceof HTMLImageElement ? el.alt : el.textContent ?? ''))
        .join(' · ')
        .slice(0, 2000);
      const w = checkLoginPage({ host: location.hostname, title: document.title, text, hasPassword: true, formTarget });
      if (!w) return;
      asked = true;
      stop();
      box.blur();
      void confirmDialog(document, {
        title: `This isn’t ${w.brand}’s sign-in page`,
        target: location.hostname,
        reasons: [...w.reasons, `${w.brand}’s real sign-in is on ${w.realDomains.join(' or ')}.`],
        proceedLabel: 'I trust this site',
        cancelLabel: 'Leave this page',
        note: 'Don’t type your password here. If you already did, change it on the real site.',
        hostile: true,
      }).then((stay) => {
        if (stay) return void trustSite(location.hostname);
        // From inside a frame, going back would only move the frame, so blank it.
        if (history.length > 1 && window === window.top) history.back();
        else location.replace('about:blank');
      });
    };
    let queued = 0;
    const observer = new MutationObserver(() => {
      queued ||= window.setTimeout(() => { queued = 0; look(findPasswordBox(document)); }, 250);
    });
    // Pages that show the password step only later are caught when the box gets the focus.
    const onFocus = (e: FocusEvent) => { if (e.target instanceof HTMLInputElement && isPasswordBox(e.target)) look(e.target); };
    const quiet = window.setTimeout(() => observer.disconnect(), 15000);
    const stop = () => { observer.disconnect(); clearTimeout(quiet); clearTimeout(queued); document.removeEventListener('focusin', onFocus, true); };
    observer.observe(document.documentElement, { childList: true, subtree: true });
    document.addEventListener('focusin', onFocus, true);
    look(findPasswordBox(document));
  },
});
