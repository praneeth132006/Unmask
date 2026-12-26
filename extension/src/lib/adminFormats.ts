/** The same policy written the way each management console expects it. */
export const CHROME_ID = 'bcogajaabcenbcbfbcgfjmccjdlfklcc';
export const FIREFOX_ID = 'unmask@praneeth132006.github.io';

export type Policy = Record<string, unknown>;
export type AdminFormat = 'google' | 'reg' | 'intune' | 'mac' | 'firefox';

export const ADMIN_FORMATS: Record<AdminFormat, { label: string; file: string }> = {
  google: { label: 'Google Admin', file: 'google-admin.json' },
  reg: { label: 'Windows registry (.reg)', file: 'unmask.reg' },
  intune: { label: 'Intune (PowerShell)', file: 'Set-UnmaskPolicy.ps1' },
  mac: { label: 'Mac profile', file: 'unmask.mobileconfig' },
  firefox: { label: 'Firefox policies.json', file: 'policies.json' },
};

const KEYS = [`Google\\Chrome\\3rdparty\\extensions\\${CHROME_ID}\\policy`, `Microsoft\\Edge\\3rdparty\\extensions\\${CHROME_ID}\\policy`];
const xml = (s: string) => s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
/** Windows reads registry text in the PC's own code page, so other letters are written as \u escapes, which JSON allows. */
const ascii = (s: string) => s.replace(/[^\x20-\x7e]/g, (c) => `\\u${c.charCodeAt(0).toString(16).padStart(4, '0')}`);
const text = (v: unknown) => ascii(typeof v === 'string' ? v : JSON.stringify(v));

function plist(v: unknown, pad: string): string {
  if (Array.isArray(v)) return `${pad}<array>\n${v.map((x) => plist(x, `${pad}  `)).join('')}${pad}</array>\n`;
  if (v && typeof v === 'object') return `${pad}<dict>\n${Object.entries(v).map(([k, x]) => `${pad}  <key>${xml(k)}</key>\n${plist(x, `${pad}  `)}`).join('')}${pad}</dict>\n`;
  if (typeof v === 'boolean') return `${pad}<${v}/>\n`;
  if (typeof v === 'number') return `${pad}<integer>${v}</integer>\n`;
  return `${pad}<string>${xml(String(v))}</string>\n`;
}

export function adminFile(format: AdminFormat, policy: Policy, uuid: () => string = () => crypto.randomUUID()): string {
  const entries = Object.entries(policy);
  if (format === 'google') return `${JSON.stringify(Object.fromEntries(entries.map(([k, v]) => [k, { Value: v }])), null, 2)}\n`;
  if (format === 'firefox') return `${JSON.stringify({ policies: { '3rdparty': { Extensions: { [FIREFOX_ID]: policy } } } }, null, 2)}\n`;
  if (format === 'reg') {
    const values = entries.map(([k, v]) => (typeof v === 'boolean' ? `"${k}"=dword:0000000${v ? 1 : 0}` : `"${k}"="${text(v).replace(/\\/g, '\\\\').replace(/"/g, '\\"')}"`));
    return ['Windows Registry Editor Version 5.00', '', ...KEYS.flatMap((k) => [`[HKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\${k}]`, ...values, ''])].join('\r\n');
  }
  if (format === 'intune') {
    const set = entries.map(([k, v]) => (typeof v === 'boolean'
      ? `  New-ItemProperty -Path $key -Name '${k}' -PropertyType DWord -Value ${v ? 1 : 0} -Force | Out-Null`
      : `  New-ItemProperty -Path $key -Name '${k}' -PropertyType String -Value '${text(v).replace(/'/g, "''")}' -Force | Out-Null`));
    return ['# Run as SYSTEM (Intune: Devices > Scripts, "Run this script using the logged on credentials" = No).', '$keys = @(', KEYS.map((k) => `  'HKLM:\\SOFTWARE\\Policies\\${k}'`).join(",\r\n"), ')', 'foreach ($key in $keys) {', '  New-Item -Path $key -Force | Out-Null', ...set, '}', ''].join('\r\n');
  }
  const payload = (domain: string, name: string) => `    <dict>
      <key>PayloadType</key>
      <string>${domain}.extensions.${CHROME_ID}</string>
      <key>PayloadIdentifier</key>
      <string>io.github.praneeth132006.unmask.${name}</string>
      <key>PayloadUUID</key>
      <string>${uuid()}</string>
      <key>PayloadVersion</key>
      <integer>1</integer>
${entries.map(([k, v]) => `      <key>${xml(k)}</key>\n${plist(v, '      ')}`).join('')}    </dict>
`;
  return `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>PayloadContent</key>
  <array>
${payload('com.google.Chrome', 'chrome')}${payload('com.microsoft.Edge', 'edge')}  </array>
  <key>PayloadDisplayName</key>
  <string>Unmask</string>
  <key>PayloadIdentifier</key>
  <string>io.github.praneeth132006.unmask</string>
  <key>PayloadType</key>
  <string>Configuration</string>
  <key>PayloadUUID</key>
  <string>${uuid()}</string>
  <key>PayloadVersion</key>
  <integer>1</integer>
  <key>PayloadScope</key>
  <string>System</string>
</dict>
</plist>
`;
}
