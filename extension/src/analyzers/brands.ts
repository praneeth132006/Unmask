import { foldText, hostInfo, registrableDomain } from '../lib/domain';

/**
 * Frequently impersonated brands and the domains they legitimately send from
 * or link to. `keywords` are matched against display names and domain labels.
 */
export interface Brand {
  name: string;
  keywords: string[];
  domains: string[];
}

export const BRANDS: Brand[] = [
  { name: 'PayPal', keywords: ['paypal'], domains: ['paypal.com', 'paypal.me', 'paypalobjects.com', 'paypal-communication.com', 'paypal.co.uk', 'paypal.de', 'paypal.fr', 'paypal.it', 'paypal.es', 'paypal.com.au', 'paypal-prepaid.com'] },
  { name: 'Apple', keywords: ['apple', 'icloud', 'itunes', 'appleid'], domains: ['apple.com', 'icloud.com', 'me.com', 'itunes.com', 'apple.news', 'apple.co', 'mzstatic.com', 'cdn-apple.com'] },
  { name: 'Microsoft', keywords: ['microsoft', 'office365', 'office 365', 'outlook', 'onedrive', 'sharepoint', 'hotmail', 'xbox'], domains: ['microsoft.com', 'office.com', 'office365.com', 'outlook.com', 'live.com', 'hotmail.com', 'onedrive.com', 'sharepoint.com', 'microsoftonline.com', 'xbox.com', 'azure.com', 'microsoft365.com', 'msn.com', 'skype.com', 'bing.com', 'windows.com', 'live.net', 'microsoftstore.com', 'office.net', 'sharepointonline.com', 'cloud.microsoft'] },
  { name: 'Google', keywords: ['google', 'gmail', 'youtube'], domains: ['google.com', 'gmail.com', 'youtube.com', 'googlemail.com', 'withgoogle.com', 'goo.gl', 'g.co', 'googleusercontent.com', 'googleapis.com', 'gstatic.com', 'google-analytics.com', 'doubleclick.net', 'googletagmanager.com'] },
  { name: 'Amazon', keywords: ['amazon', 'aws', 'prime video'], domains: ['amazon.com', 'amazon.in', 'amazon.co.uk', 'amazon.de', 'amazon.ca', 'amazonses.com', 'aws.amazon.com', 'amazonaws.com', 'primevideo.com', 'a.co', 'amzn.to', 'amzn.in', 'media-amazon.com', 'ssl-images-amazon.com', 'amazon.ae', 'amazon.co.jp', 'amazon.fr', 'amazon.it', 'amazon.es', 'amazon.com.au', 'amazonpay.in', 'amazon.nl', 'amazon.com.br', 'amazon.com.mx', 'amazon.sg', 'amazon.se', 'amazon.pl', 'audible.com'] },
  { name: 'Netflix', keywords: ['netflix'], domains: ['netflix.com', 'nflxext.com', 'nflximg.net'] },
  { name: 'Meta / Facebook', keywords: ['facebook', 'meta', 'messenger'], domains: ['facebook.com', 'facebookmail.com', 'fb.com', 'fb.me', 'meta.com', 'meta.ai', 'atmeta.com', 'messenger.com', 'threads.net', 'threads.com', 'oculus.com', 'workplace.com', 'fbcdn.net', 'facebook.net'] },
  { name: 'Instagram', keywords: ['instagram'], domains: ['instagram.com', 'mail.instagram.com'] },
  { name: 'WhatsApp', keywords: ['whatsapp'], domains: ['whatsapp.com', 'whatsapp.net'] },
  { name: 'LinkedIn', keywords: ['linkedin'], domains: ['linkedin.com', 'lnkd.in', 'licdn.com'] },
  { name: 'X / Twitter', keywords: ['twitter'], domains: ['twitter.com', 'x.com', 't.co', 'twimg.com'] },
  { name: 'GitHub', keywords: ['github'], domains: ['github.com', 'githubusercontent.com', 'github.io'] },
  { name: 'DHL', keywords: ['dhl'], domains: ['dhl.com', 'dhl.de', 'dhl.co.uk', 'dhl.in', 'dhl.fr', 'dhl.it', 'dhl.es', 'dhl.nl', 'dhl.com.au', 'dhlecommerce.co.uk', 'dhlparcel.nl'] },
  { name: 'FedEx', keywords: ['fedex'], domains: ['fedex.com'] },
  { name: 'UPS', keywords: ['ups'], domains: ['ups.com', 'theupsstore.com'] },
  { name: 'USPS', keywords: ['usps'], domains: ['usps.com', 'usps.gov'] },
  { name: 'Chase', keywords: ['chase', 'jpmorgan'], domains: ['chase.com', 'jpmorgan.com', 'jpmorganchase.com', 'chasetravel.com'] },
  { name: 'Bank of America', keywords: ['bankofamerica', 'bank of america'], domains: ['bankofamerica.com', 'bofa.com', 'ealerts.bankofamerica.com'] },
  { name: 'Wells Fargo', keywords: ['wellsfargo', 'wells fargo'], domains: ['wellsfargo.com'] },
  { name: 'Citi', keywords: ['citibank'], domains: ['citi.com', 'citibank.com'] },
  { name: 'HSBC', keywords: ['hsbc'], domains: ['hsbc.com', 'hsbc.co.uk', 'hsbc.co.in', 'hsbc.com.au', 'hsbc.com.hk', 'hsbc.com.sg', 'hsbc.ca', 'hsbc.ae', 'hsbc.fr'] },
  { name: 'Coinbase', keywords: ['coinbase'], domains: ['coinbase.com'] },
  { name: 'Binance', keywords: ['binance'], domains: ['binance.com'] },
  { name: 'Coinkite / COLDCARD', keywords: ['coinkite', 'coldcard'], domains: ['coinkite.com', 'coldcard.com', 'coldcard.io'] },
  { name: 'Ledger', keywords: ['ledger', 'ledger live', 'ledger wallet'], domains: ['ledger.com'] },
  { name: 'Trust Wallet', keywords: ['trust wallet', 'trustwallet'], domains: ['trustwallet.com'] },
  { name: 'OpenSea', keywords: ['opensea'], domains: ['opensea.io'] },
  { name: 'Ripple', keywords: ['ripple', 'ripple xrp'], domains: ['ripple.com', 'xrpl.org'] },
  { name: 'Uniswap', keywords: ['uniswap'], domains: ['uniswap.org'] },
  { name: 'SushiSwap', keywords: ['sushiswap', 'sushi swap'], domains: ['sushi.com'] },
  { name: 'Lido', keywords: ['lido finance'], domains: ['lido.fi'] },
  { name: 'Bitcoin Core', keywords: ['bitcoin core', 'bitcoincore'], domains: ['bitcoincore.org'] },
  { name: 'Trezor', keywords: ['trezor'], domains: ['trezor.io', 'trezor.com'] },
  { name: 'Kraken', keywords: ['kraken'], domains: ['kraken.com'] },
  { name: 'MetaMask', keywords: ['metamask'], domains: ['metamask.io', 'consensys.io'] },
  { name: 'DocuSign', keywords: ['docusign'], domains: ['docusign.com', 'docusign.net'] },
  { name: 'Dropbox', keywords: ['dropbox'], domains: ['dropbox.com', 'dropboxmail.com', 'hellosign.com'] },
  { name: 'Adobe', keywords: ['adobe'], domains: ['adobe.com', 'adobesign.com', 'adobe.io'] },
  { name: 'Steam', keywords: ['steam', 'steampowered'], domains: ['steampowered.com', 'steamcommunity.com'] },
  { name: 'Spotify', keywords: ['spotify'], domains: ['spotify.com'] },
  { name: 'eBay', keywords: ['ebay'], domains: ['ebay.com', 'ebay.in', 'ebay.co.uk', 'ebay.com.au', 'ebay.de', 'ebay.fr', 'ebay.it', 'ebay.es', 'ebay.ca'] },
  { name: 'Walmart', keywords: ['walmart'], domains: ['walmart.com', 'walmart.ca', 'walmart.com.mx'] },
  { name: 'IRS', keywords: ['irs'], domains: ['irs.gov'] },
  { name: 'Zoom', keywords: ['zoom'], domains: ['zoom.us', 'zoom.com'] },
  { name: 'Slack', keywords: ['slack'], domains: ['slack.com'] },
  { name: 'Okta', keywords: ['okta'], domains: ['okta.com', 'oktapreview.com'] },
  { name: 'Norton', keywords: ['norton'], domains: ['norton.com', 'nortonlifelock.com', 'gen.digital'] },
  { name: 'McAfee', keywords: ['mcafee'], domains: ['mcafee.com'] },
  { name: 'Venmo', keywords: ['venmo'], domains: ['venmo.com'] },
  { name: 'Cash App', keywords: ['cashapp', 'cash app'], domains: ['cash.app', 'square.com', 'squareup.com'] },
  { name: 'Revolut', keywords: ['revolut'], domains: ['revolut.com'] },
  { name: 'Wise', keywords: ['transferwise'], domains: ['wise.com', 'transferwise.com'] },
  { name: 'SBI', keywords: ['sbi', 'state bank of india', 'onlinesbi'], domains: ['sbi.co.in', 'onlinesbi.sbi', 'onlinesbi.com', 'sbi.bank.in', 'sbicard.com', 'sbimf.com', 'sbilife.co.in'] },
  { name: 'HDFC Bank', keywords: ['hdfc', 'hdfcbank'], domains: ['hdfcbank.com', 'hdfc.com', 'hdfcbank.net', 'hdfc.bank.in', 'hdfcbank.bank.in', 'hdfclife.com', 'hdfcergo.com', 'hdfcsec.com', 'hdfcfund.com'] },
  { name: 'ICICI Bank', keywords: ['icici', 'icicibank'], domains: ['icicibank.com', 'icici.bank.in', 'icicibank.bank.in', 'icicilombard.com', 'iciciprulife.com', 'icicidirect.com', 'icicipruamc.com'] },
  { name: 'Axis Bank', keywords: ['axisbank', 'axis bank'], domains: ['axisbank.com', 'axis.bank.in'] },
  { name: 'Paytm', keywords: ['paytm'], domains: ['paytm.com', 'paytm.in', 'paytmmoney.com', 'paytmbank.com'] },
  { name: 'PhonePe', keywords: ['phonepe'], domains: ['phonepe.com'] },
  { name: 'Flipkart', keywords: ['flipkart'], domains: ['flipkart.com'] },
  { name: 'Airtel', keywords: ['airtel'], domains: ['airtel.in', 'airtel.com'] },
  { name: 'Jio', keywords: ['jio', 'reliance jio'], domains: ['jio.com', 'ril.com'] },
  { name: 'Income Tax India', keywords: ['incometax', 'income tax department'], domains: ['incometax.gov.in', 'incometaxindia.gov.in'] },
  // By country. Each domain is the organisation’s own site; corrections are welcome.
  { name: 'Royal Mail', keywords: ['royal mail', 'royalmail'], domains: ['royalmail.com', 'royalmail.co.uk'] },
  { name: 'Evri', keywords: ['evri'], domains: ['evri.com', 'myhermes.co.uk'] },
  { name: 'DPD', keywords: ['dpd'], domains: ['dpd.com', 'dpd.co.uk', 'dpd.de', 'dpdgroup.co.uk', 'dpdlocal.co.uk', 'dpd.fr', 'dpd.nl', 'dpd.ie'] },
  { name: 'HMRC', keywords: ['hmrc', 'hm revenue customs'], domains: ['gov.uk', 'service.gov.uk'] },
  { name: 'Companies House', keywords: ['companies house'], domains: ['gov.uk', 'companieshouse.gov.uk'] },
  { name: 'NHS', keywords: ['nhs'], domains: ['nhs.uk', 'nhs.net', 'gov.uk'] },
  { name: 'DVLA', keywords: ['dvla'], domains: ['gov.uk', 'dvla.gov.uk'] },
  { name: 'Barclays', keywords: ['barclays'], domains: ['barclays.co.uk', 'barclays.com', 'barclaycard.co.uk', 'barclays', 'barclaysus.com'] },
  { name: 'Lloyds Bank', keywords: ['lloyds bank', 'lloydsbank'], domains: ['lloydsbank.co.uk', 'lloydsbank.com', 'lloydsbanking.com', 'lloydsbankinggroup.com'] },
  { name: 'NatWest', keywords: ['natwest'], domains: ['natwest.com', 'natwest.co.uk'] },
  { name: 'Santander', keywords: ['santander'], domains: ['santander.co.uk', 'santander.com', 'santander.es', 'santander.com.br', 'santander.com.mx', 'santander.pt', 'santanderbank.com', 'santander.de', 'santander.pl'] },
  { name: 'Halifax bank', keywords: ['halifax bank'], domains: ['halifax.co.uk'] },
  { name: 'Monzo', keywords: ['monzo'], domains: ['monzo.com'] },
  { name: 'Social Security', keywords: ['social security administration'], domains: ['ssa.gov'] },
  { name: 'Medicare', keywords: ['medicare'], domains: ['medicare.gov', 'cms.gov', 'hhs.gov', 'servicesaustralia.gov.au'] },
  { name: 'Australia Post', keywords: ['australia post', 'auspost'], domains: ['auspost.com.au'] },
  { name: 'Canada Post', keywords: ['canada post'], domains: ['canadapost.ca', 'canadapost-postescanada.ca'] },
  { name: 'Xero', keywords: ['xero'], domains: ['xero.com'] },
  { name: 'QuickBooks / Intuit', keywords: ['quickbooks', 'intuit', 'turbotax'], domains: ['intuit.com', 'quickbooks.com', 'turbotax.com', 'mailchimp.com'] },
  { name: 'Stripe', keywords: ['stripe'], domains: ['stripe.com'] },
  { name: 'GoCardless', keywords: ['gocardless'], domains: ['gocardless.com'] },
  { name: 'Shopify', keywords: ['shopify'], domains: ['shopify.com', 'shopifyemail.com', 'myshopify.com'] },
  { name: 'GoDaddy', keywords: ['godaddy'], domains: ['godaddy.com', 'secureserver.net'] },
  { name: 'Booking.com', keywords: ['booking com'], domains: ['booking.com', 'bstatic.com'] },
  { name: 'Airbnb', keywords: ['airbnb'], domains: ['airbnb.com', 'airbnb.co.uk', 'airbnb.co.in'] },
  { name: 'Etsy', keywords: ['etsy'], domains: ['etsy.com'] },
  { name: 'India Post', keywords: ['india post', 'indiapost'], domains: ['indiapost.gov.in', 'indiapost.in'] },
  { name: 'UIDAI / Aadhaar', keywords: ['uidai', 'aadhaar'], domains: ['uidai.gov.in'] },
  { name: 'FASTag / NHAI', keywords: ['fastag', 'nhai'], domains: ['nhai.gov.in', 'nhai.org', 'ihmcl.com', 'ihmcl.co.in', 'npci.org.in', 'nhaifastag.com'] },
  { name: 'NPCI / UPI', keywords: ['npci'], domains: ['npci.org.in', 'bhimupi.org.in'] },
  { name: 'Kotak Bank', keywords: ['kotak'], domains: ['kotak.com', 'kotak.bank.in', 'kotaksecurities.com'] },
  { name: 'Punjab National Bank', keywords: ['punjab national bank'], domains: ['pnb.co.in', 'pnbindia.in', 'pnb.bank.in', 'netpnb.com'] },
  { name: 'Bank of Baroda', keywords: ['bank of baroda'], domains: ['bankofbaroda.in', 'bankofbaroda.com', 'bankofbaroda.co.in', 'bankofbaroda.bank.in'] },
  { name: 'Canara Bank', keywords: ['canara bank'], domains: ['canarabank.com', 'canarabank.in', 'canarabank.bank.in'] },
  { name: 'IRCTC', keywords: ['irctc'], domains: ['irctc.co.in', 'irctc.com'] },
  { name: 'LIC', keywords: ['life insurance corporation', 'lic of india'], domains: ['licindia.in', 'licindia.com'] },
  { name: 'EPFO', keywords: ['epfo'], domains: ['epfindia.gov.in'] },
  { name: 'Correos', keywords: ['correos'], domains: ['correos.es', 'correos.com', 'correosexpress.com', 'correosdemexico.gob.mx', 'correos.cl', 'correos.go.cr'] },
  { name: 'Agencia Tributaria', keywords: ['agencia tributaria'], domains: ['agenciatributaria.gob.es', 'agenciatributaria.es'] },
  { name: 'BBVA', keywords: ['bbva'], domains: ['bbva.es', 'bbva.com', 'bbva.mx'] },
  { name: 'CaixaBank', keywords: ['caixabank'], domains: ['caixabank.es', 'caixabank.com'] },
  { name: 'Mercado Libre', keywords: ['mercado libre', 'mercadolibre', 'mercado livre', 'mercadolivre', 'mercado pago', 'mercadopago'], domains: ['mercadolibre.com', 'mercadolibre.com.mx', 'mercadolibre.com.ar', 'mercadolivre.com.br', 'mercadolivre.com', 'mercadopago.com', 'mercadopago.com.br', 'mercadopago.com.mx', 'mercadopago.com.ar'] },
  { name: 'Nubank', keywords: ['nubank'], domains: ['nubank.com.br', 'nu.com.mx', 'nu.com.co', 'nu.bank'] },
  { name: 'Itaú', keywords: ['itau'], domains: ['itau.com.br', 'itau-unibanco.com.br', 'itau.com', 'itaucard.com.br'] },
  { name: 'Bradesco', keywords: ['bradesco'], domains: ['bradesco', 'banco.bradesco', 'bradesco.com.br', 'bradesco.com', 'bradescard.com.br', 'bradescoseguros.com.br'] },
  { name: 'Banco do Brasil', keywords: ['banco do brasil'], domains: ['bb.com.br'] },
  { name: 'Correios', keywords: ['correios'], domains: ['correios.com.br'] },
  { name: 'Sparkasse', keywords: ['sparkasse'], domains: ['sparkasse.de', 'sparkasse.at', 's-payment.com', 'berliner-sparkasse.de', 'dsgv.de'] },
  { name: 'Deutsche Post', keywords: ['deutsche post'], domains: ['deutschepost.de', 'dhl.de', 'dhl.com', 'dpdhl.com'] },
  { name: 'Commerzbank', keywords: ['commerzbank'], domains: ['commerzbank.de', 'commerzbank.com'] },
  { name: 'Assurance Maladie', keywords: ['assurance maladie', 'ameli'], domains: ['ameli.fr', 'assurance-maladie.fr', 'info.ameli.fr'] },
  { name: 'La Poste', keywords: ['la poste', 'laposte', 'chronopost', 'colissimo'], domains: ['laposte.fr', 'laposte.net', 'laposte.info', 'chronopost.fr', 'colissimo.fr', 'chronopost.com', 'labanquepostale.fr'] },
  { name: 'Crédit Agricole', keywords: ['credit agricole'], domains: ['credit-agricole.fr', 'ca-paris.fr', 'credit-agricole.com'] },
  { name: 'BNP Paribas', keywords: ['bnp paribas'], domains: ['bnpparibas.com', 'bnpparibas.net', 'bnpparibas', 'bnpparibasfortis.be'] },
  { name: 'Poste Italiane', keywords: ['poste italiane', 'posteitaliane', 'postepay'], domains: ['poste.it', 'posteitaliane.it', 'postepay.it'] },
  { name: 'Intesa Sanpaolo', keywords: ['intesa sanpaolo', 'intesasanpaolo'], domains: ['intesasanpaolo.com'] },
  { name: 'PostNL', keywords: ['postnl'], domains: ['postnl.nl', 'postnl.com', 'postnl.be'] },
  { name: 'BCA', keywords: ['klikbca', 'bank central asia'], domains: ['bca.co.id', 'klikbca.com'] },
  { name: 'Tokopedia', keywords: ['tokopedia'], domains: ['tokopedia.com'] },
  { name: 'Shopee', keywords: ['shopee'], domains: ['shopee.com', 'shopee.co.id', 'shopee.sg', 'shopee.com.my', 'shopee.ph', 'shopee.vn', 'shopee.co.th', 'shopee.com.br', 'shopeemobile.com'] },
  { name: 'Rakuten', keywords: ['rakuten'], domains: ['rakuten.co.jp', 'rakuten.com', 'rakuten-card.co.jp', 'rakuten-bank.co.jp', 'rakuten.ne.jp'] },
  { name: 'JCB', keywords: ['jcb card'], domains: ['jcb.co.jp', 'jcb.jp', 'jcbcard.jp', 'jcb.com'] },
  { name: 'Aramex', keywords: ['aramex'], domains: ['aramex.com', 'aramex.net'] },
  { name: 'Al Rajhi Bank', keywords: ['al rajhi', 'alrajhi'], domains: ['alrajhibank.com.sa', 'alrajhibank.com'] },
];

/**
 * Brand keywords that are also everyday English words ("apple", "chase",
 * "zoom"). On their own they say nothing: Chase Thompson, apple-farm.com and
 * a "zoom call" are not impersonation. They only count with context.
 */
export const COMMON_WORD_KEYWORDS = new Set(['apple', 'outlook', 'amazon', 'meta', 'messenger', 'twitter', 'chase', 'adobe', 'steam', 'zoom', 'slack', 'ups', 'wise', 'citi', 'jio', 'evri', 'stripe', 'monzo', 'kotak', 'medicare', 'nhs', 'shopee', 'ledger', 'ripple']);

/** Words that make a name or domain sound like an official account or a login page. */
export const OFFICIAL_CONTEXT = /\b(bank|banking|support|security|secure|account|accounts|team|service|services|alert|alerts|billing|payment|payments|notification|notifications|customer|care|verify|verification|official|id|help|helpdesk|login|signin|sign in|update|noreply|no reply|admin|center|centre|wallet|refund|kyc|invoice|delivery|tracking|store|card|cards|prime|pay|online|kundenservice|kundendienst|sicherheit|konto|soporte|servicio|seguridad|cuenta|suporte|atendimento|seguran[cç]a|conta|assistance|service client|s[eé]curit[eé]|compte|assistenza|sicurezza|klantenservice|layanan)\b|(?:サポート|お客様|カスタマー|サービス|सेवा|सुरक्षा|خدمة|أمان|שירות)/i;

export function isBrandDomain(brand: Brand, registrable: string): boolean {
  if (brand.domains.some((d) => registrable === d || registrable.endsWith(`.${d}`))) return true;
  // Only banks licensed in India can register under bank.in, so the bank's own name there is the bank.
  const bankIn = registrable.match(/(?:^|\.)([a-z0-9-]+)\.bank\.in$/);
  return !!bankIn && brand.keywords.includes(bankIn[1]!);
}

/** Services run by a brand that carry other people's mail: not an imitation, but not the brand speaking either. */
export const SHARED_BRAND_DOMAINS = new Set(['googlegroups.com', 'onmicrosoft.com']);

/** Country endings sold to anyone as if they were .com, so a brand name on one proves nothing. */
const OPEN_COUNTRY_ENDINGS = new Set(['co', 'me', 'io', 'ai', 'tv', 'cc', 'ws', 'to', 'pw', 'tk', 'ml', 'ga', 'cf', 'gq', 'su', 'la', 'fm', 'gg', 'sh', 'ly', 'vc', 'im', 'st', 'nu', 'ru', 'cn']);

/** The brand's exact name on a country's ending (ebay.at, walmart.ca): how companies run their national sites. */
export function isCountrySite(brand: Brand, domain: string): boolean {
  const { label, suffix } = hostInfo(domain);
  const cc = suffix.split('.').pop() ?? '';
  return cc.length === 2 && !OPEN_COUNTRY_ENDINGS.has(cc) && brand.domains.some((d) => d.split('.')[0] === label) && brand.keywords.includes(label);
}

/** The brand whose legitimate domains include this registrable domain, if any. */
export function brandOwningDomain(registrable: string): Brand | null {
  return BRANDS.find((b) => b.domains.includes(registrable)) ?? null;
}

/**
 * Brands whose name appears as a whole word in free text such as a display name.
 * Everyday-word brands ("Chase", "Apple") need the text to be just the brand,
 * or to sound official ("Chase Bank Alerts", "Apple Support").
 */
export function brandsMentionedIn(text: string): Brand[] {
  const folded = foldText(text);
  const hay = ` ${folded} `;
  const compact = folded.replace(/ /g, '');
  const official = OFFICIAL_CONTEXT.test(text);
  return BRANDS.filter((b) =>
    b.keywords.some((k) => {
      const words = k.toLowerCase().replace(/[^a-z0-9]+/g, ' ').trim();
      if (COMMON_WORD_KEYWORDS.has(words)) {
        // "Amazon.co.jp", "Apple.com": the name with a web ending claims to be the company.
        if (new RegExp(`(?:^|[^a-z0-9-])${words}\\.(?:com?|net|org|[a-z]{2})(?:\\.[a-z]{2})?(?![a-z0-9-])`, 'i').test(text)) return true;
        const alone = hay.trim() === words || hay.trim() === b.name.toLowerCase().replace(/[^a-z0-9]+/g, ' ').trim();
        return hay.includes(` ${words} `) && (alone || official);
      }
      if (hay.includes(` ${words} `)) return true;
      // "PayPalService" style run-ons, only for distinctive keywords.
      return words.length >= 6 && !words.includes(' ') && compact.includes(words);
    }),
  );
}

const twins = (s: string) => s.replace(/[1il|]/g, 'l').replace(/0/g, 'o').replace(/5/g, 's').replace(/rn/g, 'm').replace(/vv/g, 'w');
/** A brand's name respelt with letters that look alike: "Mlcrosoft", "WaIIet". Nobody honest writes a name that way. */
export function disguisedBrand(name: string): Brand | null {
  const plain = foldText(name).replace(/ /g, '');
  // Capital I for l only shows before the case is dropped.
  const seen = twins(plain);
  for (const b of BRANDS) {
    for (const k of b.keywords) {
      const word = k.toLowerCase().replace(/[^a-z0-9]+/g, '');
      if (word.length < 6 || COMMON_WORD_KEYWORDS.has(k)) continue;
      if (!plain.includes(word) && seen.includes(twins(word))) return b;
    }
  }
  return null;
}

/**
 * Who a display name says is sending. Platforms that deliver for their members write
 * "Google Workspace via LinkedIn" or "Anna (via Google Docs)". When the email really comes
 * from the platform named after "via", the sender is that platform, and the member's name
 * before it is not a claim to be them.
 */
export function senderClaim(name: string, fromDomain: string): string {
  const m = name.match(/^(.+?)\s*\(?\bvia\s+([^()]+?)\)?\s*$/i);
  if (!m) return name;
  const platform = m[2]!;
  const org = registrableDomain(fromDomain);
  const label = org.split('.')[0]!;
  const owner = BRANDS.find((b) => isBrandDomain(b, org));
  const named = (owner && brandsMentionedIn(platform).includes(owner)) || (label.length >= 3 && platform.toLowerCase().replace(/[^a-z0-9]/g, '').includes(label));
  return named ? platform : name;
}

export const FREE_MAIL_DOMAINS = new Set([
  'gmail.com', 'googlemail.com', 'yahoo.com', 'yahoo.co.in', 'yahoo.co.uk', 'ymail.com', 'outlook.com', 'hotmail.com',
  'live.com', 'msn.com', 'aol.com', 'icloud.com', 'me.com', 'mac.com', 'protonmail.com', 'proton.me', 'pm.me',
  'gmx.com', 'gmx.net', 'gmx.de', 'mail.com', 'zoho.com', 'zohomail.com', 'yandex.com', 'yandex.ru', 'mail.ru',
  'tutanota.com', 'tuta.io', 'rediffmail.com', 'qq.com', '163.com', 'web.de', 'inbox.com', 'fastmail.com',
]);
