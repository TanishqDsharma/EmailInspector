import { brandOwned, brands, freeHosting, lookalike, shorteners } from './brands';
import type { HtmlFacts } from './html';
import { defang, isWebAddress, orgDomain, parseIp, toUnicodeHost } from './net';
import type { Finding, LinkFlag, LinkInfo } from './types';

const parse = (url: string): URL | null => { try { return new URL(url); } catch { return null; } };
const underneath = (host: string, parent: string) => host === parent || host.endsWith(`.${parent}`);

/** Removes link-scanner wrappers so the real destination is judged, not the scanner. */
export function unwrap(url: string, depth = 0): string {
  const u = parse(url);
  if (!u || depth > 4) return url;
  let next: string | null = null;
  if (u.hostname.endsWith('.safelinks.protection.outlook.com')) next = u.searchParams.get('url');
  else if (/^urldefense(?:\.proofpoint)?\.com$/.test(u.hostname)) {
    const v3 = /\/v3\/__(.+?)__;/.exec(url)?.[1];
    const v2 = u.searchParams.get('u');
    if (v3) next = v3.replace(/^(https?:)\/(?!\/)/, '$1//');
    else if (v2) { try { next = decodeURIComponent(v2.replace(/-/g, '%').replace(/_/g, '/')); } catch { next = null; } }
  } else if (/^www\.google\.[a-z.]+$/.test(u.hostname) && u.pathname === '/url') next = u.searchParams.get('q') ?? u.searchParams.get('url');
  else if (/^lm?\.(?:facebook|instagram)\.com$/.test(u.hostname)) next = u.searchParams.get('u');
  return next && /^https?:/i.test(next) ? unwrap(next, depth + 1) : url;
}

const textUrl = /\bhttps?:\/\/[^\s<>"'\u0000-\u001f]+/gi;
/** Texts often leave off the https://, and phones still make those tappable. */
const anyUrl = /\bhttps?:\/\/[^\s<>"'\u0000-\u001f]+|(?<![@\w./-])(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.){1,8}[a-z]{2,24}(?![\w@-])(?:[/?#][^\s<>"']*)?/gi;

export function textLinks(text: string, bare = false): { url: string; shown: string; index: number }[] {
  return [...text.matchAll(bare ? anyUrl : textUrl)].flatMap((m) => {
    const shown = m[0].replace(/[.,;:!?)\]}]+$/, '');
    if (/^https?:/i.test(shown)) return [{ url: shown, shown, index: m.index }];
    const host = shown.split(/[/?#]/)[0]!;
    return isWebAddress(host, shown.length > host.length) ? [{ url: `https://${shown}`, shown, index: m.index }] : [];
  });
}
const looksLikeHost = /(?:https?:\/\/)?((?:[a-z0-9\u00a1-\uffff](?:[a-z0-9\u00a1-\uffff-]*[a-z0-9\u00a1-\uffff])?\.)+[a-z\u00a1-\uffff]{2,})(?=[/:?#\s]|$)/i;
const downloads = /\.(?:exe|msi|scr|bat|cmd|ps1|vbs|js|jse|hta|jar|lnk|iso|img|vhdx?|apk|dmg|pkg|zip|rar|7z|cab|xll|docm|xlsm|pptm)$/i;

function judge(link: LinkInfo, recipients: string[], own: string[], vouchedOrg: string) {
  const add = (flag: LinkFlag, note: string) => { link.flags.push(flag); link.notes.push(note); };
  if (link.target !== link.url) add('wrapped', `Wrapped by ${parse(link.url)?.hostname}. Showing the destination inside.`);
  if (/^\s*(?:javascript|data|vbscript|file|blob):/i.test(link.target)) {
    add('script-url', 'Runs code or opens embedded data instead of a web page.');
    return;
  }
  const u = parse(link.target);
  if (!u) return;
  const unicode = toUnicodeHost(link.host);
  if (parseIp(link.host)) add('ip-host', 'Uses a bare IP address instead of a name.');
  if (u.username) add('userinfo', `Everything before the @ is decoration. The real site is ${link.host}.`);
  if (unicode !== link.host) add('punycode', `Displays as ${unicode}, using characters from other alphabets.`);
  if (shorteners.has(link.org) || shorteners.has(link.host)) add('shortener', 'A short link that hides where it goes.');
  const fake = lookalike(link.org, toUnicodeHost(link.org), own);
  if (fake) {
    add('lookalike', fake.how === 'ending' ? `Uses the name of ${fake.of} on a domain this tool doesn’t recognise.` : `Imitates ${fake.of}.`);
  }
  const official = !brandOwned(link.org) && brands.flatMap((b) => b.domains.map((d) => ({ d, name: b.name })))
    .find(({ d }) => d.length > 6 && `.${link.host}`.includes(`.${d}.`));
  if (official) add('brand-subdomain', `Starts with ${official.d}, but really belongs to ${link.org}.`);
  if (freeHosting.some((h) => underneath(link.host, h))) add('free-hosting', 'On a service where anyone can publish a page or form.');

  for (const [key, value] of [...u.searchParams, ['', decodeSafe(u.hash.slice(1))] as const]) {
    const inner = /^https?:\/\//i.test(value) ? parse(value) : null;
    if (inner && key && orgDomain(inner.hostname) !== link.org) add('open-redirect', `Carries a second address, ${inner.hostname}, and may forward there.`);
    const seen = [value, decode64(value)].join(' ').toLowerCase();
    if (recipients.some((r) => seen.includes(r)) && !link.flags.includes('recipient-in-url')) {
      add('recipient-in-url', 'Contains your email address, which can pre-fill a fake sign-in page or track you.');
    }
  }
  if (downloads.test(u.pathname)) add('download', 'Points straight to a file download.');
  if (u.protocol === 'http:') add('insecure', 'Not encrypted (http).');
  if (link.origin === 'form') add('form', 'The email contains a form that sends what you type to this address.');
  if (link.origin === 'qr') add('qr', 'Hidden in a QR code, which avoids link scanners and moves you to your phone.');

  const shown = looksLikeHost.exec(link.text)?.[1];
  if (shown && link.origin === 'html' && !link.text.includes('@')) {
    const shownOrg = orgDomain(shown);
    if (shownOrg && shownOrg !== link.org && shownOrg !== orgDomain(parse(link.url)?.hostname ?? '')) {
      // A verified sender routing its own address through a click tracker isn't deceiving anyone.
      if (shownOrg === vouchedOrg) link.notes.push(`Goes through ${link.host} first, probably to count clicks.`);
      else add('text-mismatch', `The text says ${shown}, but it opens ${link.host}.`);
    }
  }
}

function decodeSafe(text: string): string { try { return decodeURIComponent(text); } catch { return text; } }
function decode64(text: string): string {
  if (!/^[\w+/-]{12,}={0,2}$/.test(text)) return '';
  try { return atob(text.replace(/-/g, '+').replace(/_/g, '/')); } catch { return ''; }
}

export function collectLinks(
  html: HtmlFacts | null, text: string, extras: { url: string; origin: 'qr' | 'attachment'; label: string }[], recipients: string[], own: string[], vouchedOrg: string, bare = false,
): LinkInfo[] {
  const found = new Map<string, LinkInfo>();
  const add = (url: string, label: string, origin: LinkInfo['origin']) => {
    const clean = url.trim();
    if (!clean || /^(?:mailto|tel|cid|#|sms)/i.test(clean) || found.size >= 500) return;
    const full = clean.startsWith('//') ? `https:${clean}` : clean;
    const key = `${full}\n${label}`;
    const known = found.get(key);
    if (known) { known.count++; return; }
    const target = unwrap(full);
    const host = (parse(target)?.hostname ?? '').replace(/^\[|\]$/g, '');
    found.set(key, { url: full, target, text: label, host, org: parseIp(host) ? host : orgDomain(host), origin, flags: [], notes: [], count: 1 });
  };
  for (const a of html?.anchors ?? []) add(a.href, a.text, 'html');
  for (const f of html?.forms ?? []) add(f, 'Form', 'form');
  for (const r of html?.redirects ?? []) add(r, 'Automatic redirect', 'html');
  const inHtml = new Set([...found.values()].map((l) => l.url));
  for (const { url } of textLinks(text, bare)) if (!inHtml.has(url)) add(url, '', 'text');
  for (const e of extras) add(e.url, e.label, e.origin);
  const links = [...found.values()];
  for (const link of links) judge(link, recipients.map((r) => r.toLowerCase()).filter(Boolean), own, vouchedOrg);
  return links;
}

const rules: { flag: LinkFlag; severity: Finding['severity']; points: number; title: string; detail: string }[] = [
  { flag: 'text-mismatch', severity: 'serious', points: 25, title: 'Links don’t go where they say', detail: 'The visible text names one site, but the link opens another.' },
  { flag: 'script-url', severity: 'serious', points: 25, title: 'Links run code', detail: 'Genuine emails link to web pages. These would run a script or open hidden data.' },
  { flag: 'brand-subdomain', severity: 'serious', points: 28, title: 'Links dress up as a known site', detail: 'A familiar name is at the front of the address, but only the last part shows who owns it.' },
  { flag: 'userinfo', severity: 'serious', points: 22, title: 'Links hide the real site behind an @', detail: 'Browsers ignore what comes before the @, so a familiar name there means nothing.' },
  { flag: 'ip-host', severity: 'serious', points: 20, title: 'Links use a bare IP address', detail: 'Established organisations don’t send customers to numbered addresses.' },
  { flag: 'form', severity: 'serious', points: 22, title: 'The email contains a form', detail: 'Anything typed into it goes to an outside server. Genuine companies link to their site instead.' },
  { flag: 'qr', severity: 'warning', points: 16, title: 'A QR code hides a link', detail: 'QR codes get past link scanners and move you to a phone, which often has weaker protection.' },
  { flag: 'punycode', severity: 'warning', points: 14, title: 'Links use look-alike characters', detail: 'Some letters come from other alphabets. That’s normal for non-English names, and also a way to fake familiar ones.' },
  { flag: 'shortener', severity: 'warning', points: 10, title: 'Short links hide the destination', detail: 'You can’t tell where these go without opening them.' },
  { flag: 'open-redirect', severity: 'warning', points: 6, title: 'Links may forward you somewhere else', detail: 'The address contains a second address on another site.' },
  { flag: 'recipient-in-url', severity: 'warning', points: 6, title: 'Links contain your email address', detail: 'Phishing pages use this to pre-fill your address. Newsletters also use it for unsubscribe links.' },
  { flag: 'download', severity: 'warning', points: 12, title: 'Links download files directly', detail: 'These open a file rather than a page.' },
];

export function linkFindings(links: LinkInfo[], brandClaimed: string | null): Finding[] {
  const out: Finding[] = [];
  const technique = { id: 'T1566.002', name: 'Spearphishing Link' };
  const show = (l: LinkInfo, flag: LinkFlag) => {
    const note = l.notes[l.flags.indexOf(flag)];
    return `${defang(l.target.length > 160 ? `${l.target.slice(0, 160)}…` : l.target)}${note ? `\n${note}` : ''}`;
  };
  const fakes = links.filter((l) => l.flags.includes('lookalike'));
  if (fakes.length) {
    const sure = fakes.some((l) => l.notes.some((n) => n.startsWith('Imitates')));
    out.push({
      id: 'link-lookalike', category: 'links', technique, severity: sure ? 'serious' : 'warning', points: sure ? 28 : 12,
      title: sure ? 'Links imitate a trusted name' : 'Links use a known name on an unfamiliar domain',
      detail: sure ? 'The domain is built to be mistaken for the real one.' : 'This may be a regional site, or a fake. Check it before signing in.',
      evidence: fakes.slice(0, 5).map((l) => show(l, 'lookalike')),
    });
  }
  for (const rule of rules) {
    const hits = links.filter((l) => l.flags.includes(rule.flag));
    if (!hits.length) continue;
    out.push({
      id: `link-${rule.flag}`, category: 'links', severity: rule.severity, points: rule.points,
      title: rule.title, detail: rule.detail, technique, evidence: hits.slice(0, 5).map((l) => show(l, rule.flag)),
    });
  }
  const hosted = links.filter((l) => l.flags.includes('free-hosting'));
  if (hosted.length) {
    out.push({
      id: 'link-free-hosting', category: 'links', technique, severity: brandClaimed ? 'serious' : 'info', points: brandClaimed ? 22 : 3,
      title: brandClaimed ? `Claims to be ${brandClaimed}, but links to a free page host` : 'Links to a free page host',
      detail: brandClaimed ? 'A company of that size uses its own website for sign-in and support.' : 'Anyone can publish on these services. Judge the page by who sent you there.',
      evidence: hosted.slice(0, 5).map((l) => show(l, 'free-hosting')),
    });
  }
  return out;
}
