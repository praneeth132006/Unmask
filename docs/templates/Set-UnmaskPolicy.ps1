# Run as SYSTEM (Intune: Devices > Scripts, "Run this script using the logged on credentials" = No).
$keys = @(
  'HKLM:\SOFTWARE\Policies\Google\Chrome\3rdparty\extensions\bcogajaabcenbcbfbcgfjmccjdlfklcc\policy',
  'HKLM:\SOFTWARE\Policies\Microsoft\Edge\3rdparty\extensions\bcogajaabcenbcbfbcgfjmccjdlfklcc\policy'
)
foreach ($key in $keys) {
  New-Item -Path $key -Force | Out-Null
  New-ItemProperty -Path $key -Name 'protectionList' -PropertyType String -Value '{"label":"Acme IT","brands":[{"name":"Acme Payroll","domains":["acmepayroll.com"]}],"contacts":[{"name":"Zo\u00eb \u201cZ\u201d O''Neil & Co","addresses":["zoe@acme.com"]}],"trusted":["acme.com"]}' -Force | Out-Null
  New-ItemProperty -Path $key -Name 'settings' -PropertyType String -Value '{"gmailBanner":true,"clickProtection":true}' -Force | Out-Null
  New-ItemProperty -Path $key -Name 'hidePublicReports' -PropertyType DWord -Value 1 -Force | Out-Null
  New-ItemProperty -Path $key -Name 'helpText' -PropertyType String -Value 'Forward it to security@acme.com, then delete it.' -Force | Out-Null
  New-ItemProperty -Path $key -Name 'helpUrl' -PropertyType String -Value 'mailto:security@acme.com' -Force | Out-Null
  New-ItemProperty -Path $key -Name 'skipWelcome' -PropertyType DWord -Value 1 -Force | Out-Null
}
