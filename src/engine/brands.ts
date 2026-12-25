/** Often-impersonated names and the domains they really send from or link to. */
export interface Brand { name: string; match: RegExp; labels: string[]; domains: string[] }

const brand = (name: string, match: RegExp, labels: string[], ...domains: string[]): Brand => ({ name, match, labels, domains });

export const brands: Brand[] = [
  brand('Microsoft', /\b(?:microsoft|office ?365|outlook team|sharepoint|onedrive|microsoft teams)\b/i, ['microsoft', 'office365', 'sharepoint', 'onedrive'],
    'microsoft.com', 'microsoftonline.com', 'office.com', 'office365.com', 'live.com', 'outlook.com', 'sharepoint.com', 'sharepointonline.com', 'onedrive.com', 'windows.com', 'azure.com', 'xbox.com', 'office.net', 'aka.ms', '1drv.ms', 'microsoft365.com', 'microsoftemail.com', 'microsoftonline-p.com', 'sharepoint-df.com'),
  brand('Google', /\b(?:google|gmail team|google workspace)\b/i, ['google', 'gmail'], 'google.com', 'gmail.com', 'youtube.com', 'goo.gl', 'google.co.in', 'google.co.uk', 'withgoogle.com', 'forms.gle', 'goo.gle', 'googlemail.com', 'googleusercontent.com', 'googlegroups.com', 'googleapis.com', 'googleadservices.com', 'googletagmanager.com', 'google-analytics.com'),
  brand('Apple', /\b(?:apple (?:support|id|pay|store|account|inc)|icloud|itunes)\b|^apple$/i, ['appleid', 'icloud', 'itunes'], 'apple.com', 'icloud.com', 'itunes.com', 'me.com', 'mac.com'),
  brand('Amazon', /\bamazon\b/i, ['amazon'], 'amazon.com', 'amazon.in', 'amazon.co.uk', 'amazon.de', 'amazon.ca', 'amazon.fr', 'amazon.it', 'amazon.es', 'amazon.co.jp', 'amazon.com.au', 'amazonses.com', 'amazonaws.com', 'amzn.to', 'amazonpay.in', 'media-amazon.com'),
  brand('PayPal', /\bpay ?pal\b/i, ['paypal'], 'paypal.com', 'paypal.me', 'paypalobjects.com', 'paypal-communication.com'),
  brand('Meta', /\b(?:facebook|instagram|whatsapp|meta business)\b/i, ['facebook', 'instagram', 'whatsapp'], 'facebook.com', 'facebookmail.com', 'instagram.com', 'whatsapp.com', 'meta.com', 'fb.com', 'fb.me'),
  brand('LinkedIn', /\blinkedin\b/i, ['linkedin'], 'linkedin.com', 'lnkd.in', 'licdn.com'),
  brand('Netflix', /\bnetflix\b/i, ['netflix'], 'netflix.com', 'nflxext.com'),
  brand('Docusign', /\bdocu ?sign\b/i, ['docusign'], 'docusign.com', 'docusign.net'),
  brand('Dropbox', /\bdropbox\b/i, ['dropbox'], 'dropbox.com', 'dropboxmail.com', 'dropboxusercontent.com'),
  brand('Adobe', /\badobe\b/i, ['adobe'], 'adobe.com', 'adobesign.com', 'acrobat.com'),
  brand('DHL', /\bDHL\b/, ['dhlexpress'], 'dhl.com', 'dhl.de', 'dhl.co.in'),
  brand('FedEx', /\bfedex\b/i, ['fedex'], 'fedex.com'),
  brand('UPS', /^UPS\b|\bUPS (?:delivery|tracking|support|my choice)\b/, [], 'ups.com'),
  brand('USPS', /\bUSPS\b/, ['usps'], 'usps.com', 'usps.gov'),
  brand('Coinbase', /\bcoinbase\b/i, ['coinbase'], 'coinbase.com'),
  brand('Binance', /\bbinance\b/i, ['binance'], 'binance.com'),
  brand('MetaMask', /\bmetamask\b/i, ['metamask'], 'metamask.io'),
  brand('Bank of America', /\bbank of america\b/i, ['bankofamerica'], 'bankofamerica.com', 'bofa.com'),
  brand('Chase', /\b(?:jp ?morgan )?chase (?:bank|online|support|alerts?)\b/i, ['chasebank'], 'chase.com', 'jpmorgan.com'),
  brand('Wells Fargo', /\bwells ?fargo\b/i, ['wellsfargo'], 'wellsfargo.com'),
  brand('HSBC', /\bHSBC\b/i, ['hsbc'], 'hsbc.com', 'hsbc.co.uk', 'hsbc.co.in'),
  brand('HDFC Bank', /\bhdfc\b/i, ['hdfcbank'], 'hdfcbank.com', 'hdfcbank.net', 'hdfc.bank.in', 'hdfcbank.bank.in', 'hdfc.com'),
  brand('ICICI Bank', /\bicici\b/i, ['icicibank'], 'icicibank.com', 'icici.bank.in', 'icicisecurities.com', 'iciciprulife.com', 'icicilombard.com'),
  brand('State Bank of India', /\b(?:state bank of india|SBI (?:card|bank|yono|online))\b/i, ['onlinesbi'], 'sbi.co.in', 'onlinesbi.sbi', 'sbi.bank.in', 'sbicard.com'),
  brand('Axis Bank', /\baxis bank\b/i, ['axisbank'], 'axisbank.com', 'axis.bank.in'),
  brand('Paytm', /\bpaytm\b/i, ['paytm'], 'paytm.com', 'paytmbank.com'),
  brand('PhonePe', /\bphonepe\b/i, ['phonepe'], 'phonepe.com'),
];

export const freeMail = new Set([
  'gmail.com', 'googlemail.com', 'outlook.com', 'hotmail.com', 'live.com', 'msn.com', 'yahoo.com', 'yahoo.co.in', 'yahoo.co.uk',
  'ymail.com', 'aol.com', 'icloud.com', 'me.com', 'proton.me', 'protonmail.com', 'gmx.com', 'gmx.de', 'gmx.net', 'mail.com', 'zoho.com',
  'zohomail.in', 'yandex.com', 'yandex.ru', 'mail.ru', 'rediffmail.com', 'tutanota.com', 'tuta.io', 'fastmail.com', 'hey.com',
]);

export const shorteners = new Set([
  'bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'ow.ly', 'is.gd', 'buff.ly', 'cutt.ly', 'rb.gy', 'rebrand.ly', 't.ly', 'shorturl.at',
  's.id', 'tiny.cc', 'bl.ink', 'v.gd', 'qrco.de', 'lnkd.in', 'short.io', 'soo.gd',
]);

/** Places where anyone can publish a page for free, often used to host fake sign-in forms. */
export const freeHosting = [
  'web.app', 'firebaseapp.com', 'pages.dev', 'workers.dev', 'r2.dev', 'github.io', 'gitlab.io', 'netlify.app', 'vercel.app', 'glitch.me',
  'herokuapp.com', 'onrender.com', 'weebly.com', 'wixsite.com', 'webflow.io', 'blogspot.com', 'sites.google.com', 'forms.gle', 'docs.google.com',
  'forms.office.com', 'ipfs.io', 'dweb.link', 'ngrok.io', 'ngrok-free.app', 'trycloudflare.com', 'azurewebsites.net', 'web.core.windows.net',
  'blob.core.windows.net', 'storage.googleapis.com', 'my.canva.site', 'framer.app', 'notion.site', 'replit.app', 'surge.sh',
];

const confusables: Record<string, string> = {
  а: 'a', ɑ: 'a', α: 'a', е: 'e', ё: 'e', о: 'o', ο: 'o', р: 'p', ρ: 'p', с: 'c', ϲ: 'c', х: 'x', у: 'y', і: 'i', ı: 'i', ι: 'i', ј: 'j',
  ѕ: 's', ԁ: 'd', һ: 'h', ո: 'n', ν: 'v', ѵ: 'v', ԝ: 'w', ӏ: 'l', ḷ: 'l', ɡ: 'g', к: 'k', м: 'm', т: 't', в: 'b', н: 'h',
};

/** Reduces a domain label to what it looks like at a glance. */
export function skeleton(text: string): string {
  return [...text.toLowerCase().normalize('NFKD').replace(/[\u0300-\u036f]/g, '')]
    .map((c) => confusables[c] ?? c).join('')
    .replace(/0/g, 'o').replace(/[1|]/g, 'l').replace(/3/g, 'e').replace(/5/g, 's').replace(/rn/g, 'm').replace(/vv/g, 'w');
}

/** One letter added, dropped, changed or swapped. The first letter must match, or "finance" would imitate "binance". */
function near(a: string, b: string): boolean {
  if (a[0] !== b[0] || Math.abs(a.length - b.length) > 1) return false;
  let i = 0;
  while (i < a.length && a[i] === b[i]) i++;
  let x = a.length - 1, y = b.length - 1;
  while (x >= i && y >= i && a[x] === b[y]) { x--; y--; }
  const left = x - i + 1, right = y - i + 1;
  return Math.max(left, right) <= 1 || (left === 2 && right === 2 && a[i] === b[i + 1] && a[i + 1] === b[i]);
}

/** Does this brand own this registrable domain? Google and Amazon hold their name in almost every country. */
export const owns = (b: Brand, org: string) =>
  b.domains.includes(org) || (/^(?:Google|Amazon)$/.test(b.name) && new RegExp(`^${b.name.toLowerCase()}\\.(?:com?\\.)?[a-z]{2}$`).test(org));

export const brandOwned = (org: string) => brands.some((b) => owns(b, org));

export interface Lookalike { of: string; how: 'swap' | 'typo' | 'contains' | 'ending' }

/** Does this registrable domain imitate a well-known name or one of your own domains? */
export function lookalike(org: string, unicodeOrg: string, ownDomains: string[], recipientDomains: string[] = []): Lookalike | null {
  if (!org || ownDomains.includes(org) || brandOwned(org)) return null;
  const label = unicodeOrg.split('.')[0]!;
  const look = skeleton(label);
  const targets = [
    // The recipient's domain is only something to compare with. A sender can put any address in To, so it earns no trust.
    ...[...ownDomains, ...recipientDomains.filter((d) => d !== org && !freeMail.has(d))].map((d) => ({ name: d, label: d.split('.')[0]! })),
    ...brands.flatMap((b) => b.labels.map((l) => ({ name: b.name, label: l }))),
  ].filter((t) => t.label.length >= 4);
  for (const t of targets) {
    if (look === skeleton(t.label)) return { of: t.name, how: label === t.label ? 'ending' : 'swap' };
  }
  for (const t of targets) {
    const parts = look.split('-');
    if (parts.some((p) => p === skeleton(t.label))) return { of: t.name, how: 'contains' };
    if (t.label.length >= 6 && look.includes(skeleton(t.label))) return { of: t.name, how: 'contains' };
    if (t.label.length >= 6 && near(label, t.label)) return { of: t.name, how: 'typo' };
  }
  return null;
}
