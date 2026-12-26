/**
 * Scam wording in languages other than English, and which language an email is written in. Every list runs on
 * every email: the language never has to be guessed for a scam to be caught. Knowing it only decides whether
 * Unmask must say that it couldn't read the words.
 *
 * Corrections from native speakers are welcome: each entry is a plain regular expression.
 */
export interface LanguagePhrases {
  name: string;
  /** Hurry: "within 24 hours", "final notice". */
  urgency: RegExp[];
  /** Your account is or will be blocked. */
  threat: RegExp[];
  /** Confirm your identity, enter your card or password. */
  credentials: RegExp[];
  /** Prizes, refunds and fees to pay first. */
  money: RegExp[];
  /** A parcel is held until you pay. */
  parcel: RegExp[];
  /** Our bank details have changed. */
  bankChange: RegExp[];
}

export const LANGUAGES: Record<string, LanguagePhrases> = {
  es: {
    name: 'Spanish',
    urgency: [/(?:plazo|dentro|antes) de \d+ (?:horas|d[ií]as)/i, /en (?:las )?(?:próximas |proximas )?\d+ horas/i, /[úu]ltimo aviso/i, /\b(?:inmediatamente|urgente(?:mente)?|de inmediato)\b/i],
    threat: [/(?:cuenta|tarjeta|acceso)[^.\n]{0,40}(?:bloquead|suspendid|cancelad|desactivad|restringid|limitad)/i, /(?:bloquearemos|suspenderemos|cancelaremos) su/i],
    credentials: [/(?:verifi(?:que|car|ca)|confirm(?:e|ar|a)|valid(?:e|ar)|actuali(?:ce|zar|za)) (?:su|tu|sus|tus|los|la|el) (?:identidad|cuenta|datos|informaci[oó]n|contraseña|tarjeta|clave)/i, /(?:introduzca|ingrese) (?:su|sus|la|los) (?:contraseña|clave|datos|tarjeta|pin)/i, /inicio de sesi[oó]n (?:inusual|sospechoso)/i],
    money: [/devoluci[oó]n de impuestos/i, /ha (?:ganado|sido seleccionad[oa])/i, /reembolso (?:pendiente|disponible)/i, /solicite su reembolso/i],
    parcel: [/(?:paquete|env[ií]o)[^.\n]{0,50}(?:retenid|pendiente de pago|no (?:ha podido|pudo) ser entregad)/i, /tasas? de aduanas?/i, /gastos de (?:env[ií]o|aduana) (?:impagad|pendiente)/i],
    bankChange: [/(?:nuev[oa]s?|cambio de) (?:datos bancarios|cuenta bancaria|n[uú]mero de cuenta)/i, /(?:hemos|ha) cambiado (?:de banco|nuestr[oa]s? (?:datos|cuenta))/i],
  },
  pt: {
    name: 'Portuguese',
    urgency: [/(?:em|dentro de|nas pr[oó]ximas) (?:at[eé] )?\d+ (?:horas|dias)/i, /[úu]ltimo aviso/i, /\b(?:imediatamente|urgente|com urg[eê]ncia)\b/i],
    threat: [/(?:conta|cart[aã]o|cpf|acesso)[^.\n]{0,40}(?:bloquead|suspens|cancelad|encerrad|desativad|bloqueio)/i, /bloqueio d[oe] (?:seu )?cpf/i, /negativa[cç][aã]o/i],
    credentials: [/(?:confirm(?:e|ar)|verifi(?:que|car)|valid(?:e|ar)|atuali(?:ze|zar)) (?:sua|seu|seus|suas|os|a) (?:identidade|conta|dados|senha|cpf|cadastro|cart[aã]o)/i, /(?:digite|informe|insira) (?:sua|seu|a) (?:senha|cpf|cart[aã]o|token)/i, /transa[cç][aã]o suspeita/i],
    money: [/boleto vencido/i, /voc[eê] (?:ganhou|foi (?:sorteado|selecionad[oa]))/i, /restitui[cç][aã]o (?:do imposto|dispon[ií]vel|pendente)/i, /resgat(?:e|ar) (?:seu|seus) (?:pr[eê]mio|pontos)/i],
    parcel: [/(?:encomenda|pacote|objeto)[^.\n]{0,50}(?:retid|taxad|aguardando pagamento|n[aã]o p[oô]de ser entregue)/i, /taxa (?:alfandeg[aá]ria|de importa[cç][aã]o|de entrega)/i],
    bankChange: [/(?:novos? dados banc[aá]rios|nova conta banc[aá]ria|altera[cç][aã]o de (?:dados banc[aá]rios|conta|iban))/i, /mud[aá]mos de banco|mudamos de conta/i],
  },
  fr: {
    name: 'French',
    urgency: [/(?:sous|dans(?: les)?|d'ici) \d+ (?:heures|jours|h\b)/i, /dernier (?:rappel|avis|avertissement)/i, /\b(?:imm[eé]diatement|d[eè]s maintenant|sans d[eé]lai)\b/i],
    threat: [/(?:compte|carte|acc[eè]s|droits)[^.\n]{0,45}(?:suspendu|bloqu[eé]|d[eé]sactiv|supprim|ferm[eé]|restreint|expire)/i],
    credentials: [/(?:v[eé]rifi(?:ez|er)|confirm(?:ez|er)|mett(?:ez|re) [aà] jour|valid(?:ez|er)) (?:votre|vos) (?:identit[eé]|compte|informations|coordonn[eé]es|mot de passe|carte|dossier)/i, /connectez-vous pour (?:v[eé]rifier|confirmer)/i, /saisi(?:ssez|r) (?:votre|vos) (?:mot de passe|code|carte|identifiants)/i, /connexion (?:inhabituelle|suspecte)/i],
    money: [/remboursement (?:d'imp[oô]ts?|en attente|disponible)/i, /vous avez (?:gagn[eé]|[eé]t[eé] s[eé]lectionn[eé])/i],
    parcel: [/(?:colis|livraison)[^.\n]{0,50}(?:en attente|bloqu[eé]|retenu|n'a pas pu [eê]tre livr[eé]|suspendu)/i, /frais de (?:douane|livraison)[^.\n]{0,20}(?:impay|de \d|\d)/i],
    bankChange: [/(?:nouve(?:au|lles?)|changement de|modification de) (?:rib|iban|coordonn[eé]es bancaires|compte bancaire)/i, /(?:notre|mon) (?:rib|iban) a chang[eé]/i],
  },
  de: {
    name: 'German',
    urgency: [/(?:innerhalb von|binnen|in den n[aä]chsten) \d+ (?:stunden|tagen|std)/i, /letzte (?:mahnung|warnung|erinnerung|aufforderung)/i, /\b(?:umgehend|unverz[uü]glich|dringend|sofort)\b/i, /nur (?:noch )?\d+ stunden g[uü]ltig/i],
    threat: [/(?:konto|karte|zugang|zugriff|pushtan)[^.\n]{0,60}(?:gesperrt|eingeschr[aä]nkt|geschlossen|deaktiviert|l[aä]uft (?:heute |bald )?ab)/i],
    credentials: [/(?:best[aä]tigen|verifizieren|aktualisieren|[uü]berpr[uü]fen) sie (?:ihre?n? )(?:identit[aä]t|konto|daten|zugangsdaten|zahlungsdaten|passwort|angaben)/i, /geben sie (?:ihre?n? )(?:kartendaten|passwort|pin|tan|zugangsdaten)/i, /ungew[oö]hnliche (?:anmeldung|aktivit[aä]t)/i],
    money: [/steuer(?:r[uü]ck)?erstattung/i, /sie haben (?:gewonnen|einen? .{0,20}gewonnen)/i, /um das geld zu erhalten/i],
    parcel: [/(?:paket|sendung|lieferung)[^.\n]{0,50}(?:zur[uü]ckgehalten|konnte nicht zugestellt|wartet|angehalten)/i, /(?:zoll|versand)geb[uü]hr(?:en)?/i],
    bankChange: [/(?:neue|ge[aä]nderte) (?:bankverbindung|kontodaten|iban|kontoverbindung)/i, /(?:unsere|meine) bankverbindung (?:hat sich ge[aä]ndert|wurde ge[aä]ndert)/i],
  },
  it: {
    name: 'Italian',
    urgency: [/entro (?:e non oltre )?\d+ (?:ore|giorni)/i, /ultimo (?:avviso|sollecito)/i, /\b(?:immediatamente|urgente(?:mente)?|subito)\b/i],
    threat: [/(?:conto|carta|account|accesso|utenza)[^.\n]{0,45}(?:bloccat|sospes|limitat|disattivat|chius)/i],
    credentials: [/(?:verific(?:a|are|hi)|conferm(?:a|are|i)|aggiorn(?:a|are|i)) (?:la tua|il tuo|i tuoi|la sua|il suo|i suoi|i|l') ?(?:identit[aà]|account|conto|dati|password|carta)/i, /inseri(?:sci|re|sca) (?:la tua|il tuo|i tuoi|la|i) (?:password|pin|carta|dati|credenziali)/i, /accesso (?:insolito|sospetto|anomalo)/i],
    money: [/rimborso (?:fiscale|in attesa|disponibile)/i, /hai vinto|ha vinto/i],
    parcel: [/(?:pacco|spedizione)[^.\n]{0,50}(?:in giacenza|trattenut|bloccat|in attesa|non [eè] stato consegnato)/i, /spese (?:doganali|di spedizione|di consegna)/i],
    bankChange: [/(?:nuove? |cambio |variazione )(?:coordinate bancarie|iban|conto corrente|del conto)/i],
  },
  nl: {
    name: 'Dutch',
    urgency: [/binnen \d+ (?:uur|dagen)/i, /laatste (?:waarschuwing|herinnering|aanmaning)/i, /\b(?:onmiddellijk|dringend|zo snel mogelijk)\b/i],
    threat: [/(?:rekening|account|betaalpas|toegang)[^.\n]{0,45}(?:geblokkeerd|opgeschort|beperkt|verloopt|gesloten)/i],
    credentials: [/(?:bevestig|verifieer|controleer|werk) (?:uw|je) (?:identiteit|account|gegevens|rekening|wachtwoord)/i, /voer (?:uw|je) (?:pincode|wachtwoord|kaartgegevens|gegevens) in/i],
    money: [/belastingteruggave/i, /(?:u hebt|je hebt|u heeft) (?:gewonnen|een prijs)/i],
    parcel: [/(?:pakket|zending)[^.\n]{0,50}(?:vastgehouden|niet (?:worden )?bezorgd|wacht)/i, /(?:douane|verzend|bezorg)kosten/i],
    bankChange: [/(?:nieuw|gewijzigd)e? (?:rekeningnummer|bankgegevens|iban)/i],
  },
  id: {
    name: 'Indonesian',
    urgency: [/(?:dalam|waktu) \d+ (?:jam|hari)/i, /\b(?:segera|secepatnya)\b/i, /peringatan terakhir/i],
    threat: [/(?:rekening|akun|kartu)[^.\n]{0,45}(?:diblokir|ditangguhkan|ditutup|dinonaktifkan|dibekukan)/i],
    credentials: [/(?:verifikasi|konfirmasi|perbarui) (?:akun|rekening|data|identitas|kata sandi)/i, /masukkan (?:pin|kata sandi|kode otp|password|nomor kartu)/i],
    money: [/(?:pemenang undian|undian berhadiah|klaim hadiah)/i, /(?:transfer|bayar) biaya admin/i, /selamat[!,]? anda (?:terpilih|pemenang|memenangkan)/i],
    parcel: [/paket[^.\n]{0,45}(?:tertahan|ditahan|gagal dikirim)/i, /(?:biaya|bea) (?:cukai|pabean)/i],
    bankChange: [/(?:perubahan|nomor) rekening baru|rekening (?:kami )?(?:telah )?berubah/i],
  },
  hi: {
    name: 'Hindi',
    urgency: [/(?:\d+|२४|४८) ?(?:घंटे|घंटों|दिन)/, /(?:तुरंत|तत्काल|जल्द से जल्द|अंतिम (?:सूचना|चेतावनी))/, /\b(?:turant|abhi|aaj hi|jaldi)\b/i],
    threat: [/(?:खाता|खाते|कार्ड|सिम|कनेक्शन|बिजली)[^।\n]{0,60}(?:बंद|निलंबित|ब्लॉक|काट|रोक)/, /\b(?:khata|account|bijli|card|sim)\b[^.\n]{0,45}\b(?:band ho|band kar|block|kaat|kat jaye)/i],
    credentials: [/(?:केवाईसी|आधार|पैन|पासवर्ड|ओटीपी|पिन)[^।\n]{0,40}(?:अपडेट|सत्यापित|दर्ज|साझा|डालें)/, /(?:अपना|अपने) (?:केवाईसी|खाते को सत्यापित|खाता सत्यापित|पहचान)/, /\b(?:kyc|aadhaar|pan|otp|pin)\b[^.\n]{0,40}\b(?:karwa|karein|karo|daalein|dalein|batayein|bhejein)/i],
    money: [/(?:लॉटरी|इनाम|पुरस्कार|जीत(?:ा|े|ी) है|रिफंड)/, /\b(?:lottery|inaam|inam) (?:jeet|laga)/i],
    parcel: [/(?:पार्सल|पैकेज)[^।\n]{0,50}(?:रोक|रुका|शुल्क)/, /(?:सीमा|कस्टम) शुल्क/],
    bankChange: [/(?:नया|बदला|बदल गया)[^।\n]{0,20}(?:बैंक खाता|खाता संख्या)/],
  },
  te: {
    name: 'Telugu',
    urgency: [/\d+ ?గంటల్లో/, /(?:వెంటనే|తక్షణమే|చివరి (?:నోటీసు|హెచ్చరిక))/],
    threat: [/(?:ఖాతా|కార్డ్|ఫాస్టాగ్)[^.\n]{0,60}(?:నిలిపివేయ|మూసివేయ|బ్లాక్)/],
    credentials: [/(?:కేవైసీ|ఆధార్|ఓటీపీ|పిన్|పాస్‌?వర్డ్)[^.\n]{0,40}(?:అప్‌?డేట్|నమోదు|ధృవీకరించ)/, /ఖాతాను ధృవీకరించ/],
    money: [/(?:లాటరీ|బహుమతి|గెలుచుకున్నారు)/],
    parcel: [/పార్సిల్[^.\n]{0,50}(?:నిలిపివేయ|రుసుము)/],
    bankChange: [],
  },
  ta: {
    name: 'Tamil',
    urgency: [/\d+ ?மணி நேரத்திற்குள்/, /(?:உடனடியாக|இறுதி (?:அறிவிப்பு|எச்சரிக்கை))/],
    threat: [/(?:கணக்கு|கார்டு|அட்டை)[^.\n]{0,60}(?:முடக்க|நிறுத்த|மூட)/],
    credentials: [/(?:கேஒய்சி|ஆதார்|ஓடிபி|கடவுச்சொல்)[^.\n]{0,40}(?:புதுப்பி|உள்ளிட|சரிபார்)/, /கணக்கை சரிபார்/],
    money: [/(?:லாட்டரி|பரிசு) (?:வென்|பெற்)/],
    parcel: [/பார்சல்[^.\n]{0,70}(?:நிறுத்தி|கட்டணம்)/, /சுங்கக் கட்டண/],
    bankChange: [],
  },
  ja: {
    name: 'Japanese',
    urgency: [/\d+ ?時間以内/, /(?:至急|緊急|直ちに|今すぐ|最終(?:警告|通知))/],
    threat: [/(?:アカウント|カード|口座|サービス|ご利用)[^。\n]{0,40}(?:停止|制限|凍結|無効|閉鎖|ロック)/],
    credentials: [/(?:本人確認|お支払い情報|カード番号|暗証番号|パスワード|アカウント(?:情報)?)[^。\n]{0,25}(?:更新|確認|入力|行って)/, /不審なログイン|不正(?:利用|アクセス|ログイン)/],
    money: [/(?:当選|還付金|賞金)[^。\n]{0,20}(?:受け取|受取|手続|おめでとう)/],
    parcel: [/(?:荷物|お届け物|配送)[^。\n]{0,40}(?:保管|持ち帰|未払い|配達できません)/, /関税/],
    bankChange: [/(?:振込先|銀行口座)[^。\n]{0,15}(?:変更|変わり)/],
  },
  ar: {
    name: 'Arabic',
    urgency: [/(?:خلال|في غضون) (?:\d+|[٠-٩]+) ?(?:ساعة|ساعات|أيام|يوم)/, /(?:فورا|فوراً|عاجل|على الفور|إنذار أخير|الإشعار الأخير)/],
    threat: [/(?:إيقاف|تعليق|إغلاق|تجميد|حظر) (?:حسابك|بطاقتك|حسابكم|بطاقتكم|الحساب)/],
    credentials: [/(?:تأكيد|تحديث|التحقق من|إدخال) (?:هويتك|حسابك|بياناتك|بيانات|كلمة المرور|رقم البطاقة|معلوماتك)/, /نشاط (?:غير معتاد|مشبوه)/],
    money: [/(?:لقد ربحت|مبروك.{0,30}(?:فزت|ربحت)|استرداد (?:ضريبي|مبلغ))/],
    parcel: [/(?:شحنتك|طردك|الطرد|الشحنة)[^.\n]{0,50}(?:معلق|محتجز|رسوم)/, /رسوم جمركية/],
    bankChange: [/(?:تغيير|تحديث) (?:الحساب البنكي|رقم الآيبان|بيانات البنك)/],
  },
  he: {
    name: 'Hebrew',
    urgency: [/תוך \d+ (?:שעות|ימים)/, /(?:מיידית|דחוף|באופן מיידי|התראה אחרונה)/],
    threat: [/(?:חשבונך|החשבון שלך|הכרטיס שלך|כרטיסך)[^.\n]{0,40}(?:נחסם|הושעה|ייחסם|ייסגר|הוגבל)/],
    credentials: [/(?:אמת|אשר|עדכן|לאמת|לעדכן|הזן) (?:את )?(?:זהותך|חשבונך|הפרטים|פרטיך|הסיסמה|פרטי)/, /פעילות חשודה/],
    money: [/(?:זכית|החזר מס|לקבלת הפרס)/],
    parcel: [/(?:החבילה|המשלוח)[^.\n]{0,40}(?:מעוכב|עוכב|ממתינ)/, /דמי (?:מכס|משלוח)/],
    bankChange: [/(?:שינוי|עדכון) פרטי (?:בנק|חשבון)/],
  },
};

type Kind = Exclude<keyof LanguagePhrases, 'name'>;

/** The phrases of one kind found in any language. */
export function foreignPhrases(text: string, kind: Kind): string[] {
  const out = new Set<string>();
  for (const l of Object.values(LANGUAGES)) for (const p of l[kind]) {
    const m = text.match(p);
    if (m) out.add(m[0].trim());
  }
  return [...out];
}

/** Languages recognised by their alphabet. Several use one alphabet, so the name is the alphabet's when unsure. */
const SCRIPTS: [RegExp, string, boolean][] = [
  [/\p{Script=Hiragana}|\p{Script=Katakana}/gu, 'Japanese', true],
  [/\p{Script=Hangul}/gu, 'Korean', false],
  [/\p{Script=Han}/gu, 'Chinese', false],
  [/\p{Script=Devanagari}/gu, 'Hindi', true],
  [/\p{Script=Telugu}/gu, 'Telugu', true],
  [/\p{Script=Tamil}/gu, 'Tamil', true],
  [/\p{Script=Bengali}/gu, 'Bengali', false],
  [/\p{Script=Gujarati}/gu, 'Gujarati', false],
  [/\p{Script=Gurmukhi}/gu, 'Punjabi', false],
  [/\p{Script=Kannada}/gu, 'Kannada', false],
  [/\p{Script=Malayalam}/gu, 'Malayalam', false],
  [/\p{Script=Sinhala}/gu, 'Sinhala', false],
  [/\p{Script=Arabic}/gu, 'Arabic', true],
  [/\p{Script=Hebrew}/gu, 'Hebrew', true],
  [/\p{Script=Cyrillic}/gu, 'Russian, Ukrainian or another language in Cyrillic', false],
  [/\p{Script=Greek}/gu, 'Greek', false],
  [/\p{Script=Thai}/gu, 'Thai', false],
  [/\p{Script=Georgian}/gu, 'Georgian', false],
  [/\p{Script=Armenian}/gu, 'Armenian', false],
];

/** Small everyday words that only one of these languages uses often. */
const COMMON: Record<string, string> = {
  English: 'the and you your for with this that have are from will our please not can has was',
  Spanish: 'el los las una para con por su que del está usted como más pero cuenta hola',
  Portuguese: 'o os uma para com não seu sua você em do da mais foi são olá está',
  French: 'le les une pour avec vous votre est dans des pas nous sur vos bonjour cette',
  German: 'der die das und sie ihr ihre ist nicht mit für wir eine auf bitte ich',
  Italian: 'il gli una per con che non della sono è tuo suo questo ciao nel',
  Dutch: 'het een van voor met uw niet wij naar deze zijn bij wordt u ik',
  Indonesian: 'yang dan anda untuk dengan ini kami tidak akan dari telah akun kamu',
  Polish: 'nie się na jest że dla oraz do z twoje państwa proszę został w',
  Turkish: 've bir bu için ile değil hesabınız lütfen olarak size çok da',
  Swedish: 'och att det är för inte med som ditt din har vi på en',
  Danish: 'og det er ikke til din dit med som har vi på af en',
  Norwegian: 'og det er ikke til din ditt med som har vi på av en',
  Romanian: 'și nu este pentru cu dumneavoastră să în că sunt vă contul',
  Vietnamese: 'của và bạn không là cho được tài khoản với trong này',
  Czech: 'je na že se pro vaše prosím nebo není jsme byl účet',
  Hungarian: 'és a az nem hogy egy vagy kérjük fiók önnek ez',
  Finnish: 'ja on ei että tilisi sinun olet tai voit hei mutta',
};
const COMMON_SETS = Object.entries(COMMON).map(([name, words]) => [name, new Set(words.split(' '))] as const);
const READS = new Set(['English', ...Object.values(LANGUAGES).map((l) => l.name)]);

/** The language of the text, and whether Unmask has scam wording for it. Null when there is too little text to tell. */
export function detectLanguage(text: string): { name: string; reads: boolean } | null {
  const sample = text.slice(0, 6000).replace(/https?:\/\/\S+|\S+@\S+/g, ' ');
  const letters = sample.match(/\p{L}/gu)?.length ?? 0;
  if (letters < 25) return null;
  // Japanese is written mostly in Chinese characters, with some kana.
  const kana = sample.match(/\p{Script=Hiragana}|\p{Script=Katakana}/gu)?.length ?? 0;
  for (const [re, name, reads] of SCRIPTS) {
    const n = sample.match(re)?.length ?? 0;
    if (name === 'Japanese' ? kana > letters * 0.1 : n > letters * 0.4) return { name, reads };
  }
  const words = sample.toLowerCase().match(/[\p{L}\p{M}]+/gu) ?? [];
  if (words.length < 8) return null;
  const [best, second] = COMMON_SETS.map(([name, set]) => ({ name, n: words.filter((w) => set.has(w)).length })).sort((a, b) => b.n - a.n);
  if (!best || best.n < 3 || best.n < words.length * 0.08 || (second && best.n === second.n && READS.has(best.name) !== READS.has(second.name))) return null;
  return { name: best.name, reads: READS.has(best.name) };
}
