/**
 * Where to report a scam and get help, by country. Only official pages and
 * numbers. `checked` is when somebody last opened the page and saw the number;
 * leave it out when that couldn't be done, and check again before a release.
 */
export interface CountryHelp {
  name: string;
  /** Money already sent, or bank details given. */
  money: { text: string; url?: string; tel?: string }[];
  /** Report the scam email, text or call. */
  report: { text: string; url?: string; email?: string }[];
  checked?: string;
}

export const COUNTRY_HELP: Record<string, CountryHelp> = {
  IN: {
    name: 'India',
    money: [{ text: 'Call the cybercrime helpline 1930 at once. The sooner you call, the better the chance to stop the payment.', tel: '1930' }, { text: 'Then report it at cybercrime.gov.in.', url: 'https://cybercrime.gov.in' }],
    report: [{ text: 'Calls, SMS and WhatsApp messages: Chakshu on Sanchar Saathi, within 30 days.', url: 'https://sancharsaathi.gov.in/sfc/' }, { text: 'Phishing emails: CERT-In.', email: 'incident@cert-in.org.in' }],
    checked: '2026-12-26',
  },
  US: {
    name: 'United States',
    money: [{ text: 'Report the loss to the FBI’s Internet Crime Complaint Center.', url: 'https://www.ic3.gov' }, { text: 'If someone has your Social Security number or ID, follow the steps at IdentityTheft.gov.', url: 'https://www.identitytheft.gov' }],
    report: [{ text: 'Report the scam to the Federal Trade Commission.', url: 'https://reportfraud.ftc.gov' }, { text: 'Scam texts: forward them to 7726.' }],
    checked: '2026-12-26',
  },
  GB: {
    name: 'United Kingdom',
    money: [{ text: 'Call 159 to reach your bank safely (most UK banks take part).', tel: '159' }, { text: 'Then tell Report Fraud: 0300 123 2040. In Scotland, call the police on 101.', tel: '03001232040', url: 'https://www.reportfraud.police.uk' }],
    report: [{ text: 'Forward the email to the National Cyber Security Centre.', email: 'report@phishing.gov.uk' }, { text: 'Scam texts: forward them to 7726.' }],
    checked: '2026-12-26',
  },
  CA: {
    name: 'Canada',
    money: [{ text: 'Tell the Canadian Anti-Fraud Centre: 1-888-495-8501.', tel: '18884958501', url: 'https://antifraudcentre-centreantifraude.ca/report-signalez-eng.htm' }],
    report: [{ text: 'Report the scam to the Canadian Anti-Fraud Centre.', url: 'https://antifraudcentre-centreantifraude.ca/report-signalez-eng.htm' }],
    checked: '2026-12-26',
  },
  AU: {
    name: 'Australia',
    money: [{ text: 'Report it to the police through ReportCyber.', url: 'https://www.cyber.gov.au/report-and-recover/report' }],
    report: [{ text: 'Report the scam to Scamwatch.', url: 'https://www.scamwatch.gov.au/report-a-scam' }],
  },
};

/** The country from the browser's language setting ("en-IN"), or null when we have no page for it. */
export function countryFrom(languages: readonly string[]): string | null {
  for (const l of languages) {
    const region = l.split('-').pop()?.toUpperCase();
    if (l.includes('-') && region && COUNTRY_HELP[region]) return region;
  }
  return null;
}
