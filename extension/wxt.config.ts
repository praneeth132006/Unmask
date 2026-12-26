import { defineConfig } from 'wxt';
import tailwindcss from '@tailwindcss/vite';
import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';

/**
 * Chrome refuses a content script containing Unicode noncharacters such as
 * U+FFFF (it says the file "isn't UTF-8") and then won't load the extension
 * at all. Fail the build instead of shipping that.
 */
function assertNoNoncharacters(dir: string): void {
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const path = join(dir, entry.name);
    if (entry.isDirectory()) assertNoNoncharacters(path);
    else if (entry.name.endsWith('.js')) {
      const bad = readFileSync(path, 'utf8').match(/[\uFDD0-\uFDEF\uFFFE\uFFFF]/);
      if (bad) throw new Error(`${path} contains U+${bad[0].charCodeAt(0).toString(16).toUpperCase()}; write it as an escape in the source.`);
    }
  }
}

/** The only sites a published build may reach without asking. Keep in step with PERMISSIONS.md. */
const HOST_PERMISSIONS = [
  'https://mail.google.com/*',
  // "Download original" can redirect to Google's content host.
  'https://*.googleusercontent.com/*',
  'https://www.virustotal.com/*',
  'https://urlscan.io/*',
  // Domain intelligence: certificate history and mail DNS records (only domain names are sent).
  'https://crt.sh/*',
  'https://dns.google/*',
];

/**
 * WXT adds the sites of every run-time content script to host_permissions.
 * The sign-in guard's are "every website", which must stay optional: asked for
 * only when the user turns that guard on. Take them out, and fail the build
 * if anything else undocumented gets in.
 */
function keepHostPermissionsMinimal(generated: unknown): void {
  const manifest = generated as { host_permissions?: string[] };
  const hosts = (manifest.host_permissions ?? []).filter((h) => h !== 'https://*/*' && h !== 'http://*/*');
  if (!process.env.UNMASK_E2E) {
    const extra = hosts.filter((h) => !HOST_PERMISSIONS.includes(h));
    if (extra.length) throw new Error(`Undocumented host permissions in the manifest: ${extra.join(', ')}`);
  }
  manifest.host_permissions = hosts;
}

export default defineConfig({
  srcDir: '.',
  // Visible folder at the repo root: load UNMASK/build/unmask-chrome via "Load unpacked".
  outDir: '../build',
  // UNMASK_E2E=1 builds a test copy (build/unmask-e2e) with host permission for the e2e test domain only.
  outDirTemplate: process.env.UNMASK_E2E ? 'unmask-e2e' : 'unmask-{{browser}}{{modeSuffix}}',
  // Release asset name, e.g. build/unmask-chrome-0.2.0.zip.
  zip: { artifactTemplate: 'unmask-{{browser}}-{{packageVersion}}.zip' },
  modules: ['@wxt-dev/module-react'],
  hooks: {
    'build:done': (wxt) => assertNoNoncharacters(wxt.config.outDir),
    // Safari has no side panel and no offscreen documents. Its background runs as a
    // non-persistent page, which has the DOM parser the analysis needs.
    'build:manifestGenerated': (wxt, manifest) => {
      keepHostPermissionsMinimal(manifest);
      if (wxt.config.browser !== 'safari') return;
      manifest.permissions = (manifest.permissions ?? []).filter((p) => p !== 'sidePanel' && p !== 'offscreen');
      delete (manifest as { side_panel?: unknown }).side_panel;
      const bg = manifest.background as { service_worker?: string } | undefined;
      if (bg?.service_worker) manifest.background = { scripts: [bg.service_worker], persistent: false } as unknown as typeof manifest.background;
    },
  },
  vite: () => ({
    plugins: [tailwindcss()],
    // tldts bundles the full public-suffix list; a large single chunk is fine for an extension page.
    build: { chunkSizeWarningLimit: 1500 },
  }),
  manifest: ({ browser }) => ({
    name: 'Unmask — Phishing Email Inspector',
    short_name: 'Unmask',
    description:
      'See what a suspicious email is really hiding: real sender, real links, hidden text and attachment checks.',
    // offscreen: HTML parsing for the in-Gmail checks if Gmail ever blocks it in the content script.
    permissions: ['storage', 'tabs', 'webRequest', ...(browser === 'firefox' || browser === 'safari' ? [] : ['offscreen'])],
    // The safe view shows untrusted HTML in a frame. Nothing from the web may ever load in a frame here.
    content_security_policy: { extension_pages: "script-src 'self'; object-src 'self'; frame-src 'self'" },
    // Asked for only when the user first clicks "Trace redirects" (built-in tracer).
    optional_host_permissions: ['<all_urls>'],
    // Asked for only when the user turns on "Warn on fake sign-in pages on any website".
    optional_permissions: ['scripting'],
    host_permissions: [
      ...HOST_PERMISSIONS,
      ...(process.env.UNMASK_E2E
        ? [
            '*://*.unmask-e2e.test/*',
            // Test build only: lets the screenshot and end-to-end runs reach the services (mocked) without a permission prompt.
            'https://docs.google.com/*',
            'https://drive.google.com/*',
            'https://www.hybrid-analysis.com/*',
            'https://mb-api.abuse.ch/*',
            'https://urlhaus-api.abuse.ch/*',
            'https://checkurl.phishtank.com/*',
          ]
        : []),
    ],
    action: {
      default_title: 'Open Unmask',
      // Safari has no side panel: the same page opens from the toolbar button instead.
      ...(browser === 'safari' ? { default_popup: 'sidepanel.html' } : {}),
    },
    // Lets an IT admin push a shared protection list by policy (docs/TEAMS.md). Firefox reads managed storage from its own enterprise policies.
    ...(browser === 'firefox' || browser === 'safari' ? {} : { storage: { managed_schema: 'managed_schema.json' } }),
    ...(browser === 'firefox'
      ? {
          browser_specific_settings: {
            gecko: {
              id: 'unmask@praneeth132006.github.io',
              // world: 'MAIN' content scripts (the Gmail session token reader) need Firefox 128.
              strict_min_version: '128.0',
              // No data goes to the developer. Lookups send the names of websites in an email to public
              // registries, so in Firefox they stay off until the user turns them on and Firefox asks.
              data_collection_permissions: { required: ['none'], optional: ['personalCommunications'] },
            },
          },
        }
      : {}),
  }),
});
