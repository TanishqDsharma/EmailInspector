import { brandOwned, brands, freeMail, lookalike, owns, skeleton, type Brand } from './brands';
import { isVouched } from './auth';
import { orgDomain, toUnicodeHost } from './net';
import type { Address, AnalysisOptions, Authentication, Finding } from './types';

const impersonation = { id: 'T1656', name: 'Impersonation' };
const words = (name: string) => skeleton(name).replace(/[^\p{L}\p{N}]+/gu, ' ').trim().split(' ').filter(Boolean).sort().join(' ');

/** The company a sender claims to be, when their address doesn't belong to it. */
export function claimedBrand(from: Address | undefined): Brand | null {
  if (!from) return null;
  const claimed = brands.find((b) => b.match.test(from.name));
  // Anyone can open an outlook.com or gmail.com mailbox, so those never prove the brand.
  return claimed && (freeMail.has(from.org) || !owns(claimed, from.org)) ? claimed : null;
}

export const isOfficialSender = (from: Address | undefined, own: string[]) =>
  !!from && (own.includes(from.org) || (!freeMail.has(from.org) && brandOwned(from.org)));

export function identityFindings(args: {
  from?: Address; fromCount: number; replyTo: Address[]; returnPath: string; messageId?: string;
  auth: Authentication; options: AnalysisOptions; own: string[]; recipientDomains: string[];
}): Finding[] {
  const { from, replyTo, auth, options, own } = args;
  const out: Finding[] = [];
  const add = (f: Omit<Finding, 'category'>) => out.push({ category: 'identity', ...f });
  if (!from?.address) {
    add({ id: 'no-from', severity: 'warning', points: 12, title: 'No usable sender address', detail: 'The From header is missing or malformed.' });
    return out;
  }
  if (args.fromCount > 1) {
    add({ id: 'many-from', severity: 'serious', points: 25, title: 'More than one From header', detail: 'Mail programs may show a different sender from the one that was checked. Normal software never does this.' });
  }

  const embedded = /[\w.+-]+@((?:[\w-]+\.)+[a-z]{2,})/i.exec(from.name);
  if (embedded && orgDomain(embedded[1]!) !== from.org) {
    add({
      id: 'name-address', severity: 'serious', points: 28, technique: impersonation,
      title: 'The sender’s name shows a different address', detail: 'Many phones show only the name, so you’d see the fake address and not the real one.',
      evidence: [`Shown: ${embedded[0]}`, `Actual: ${from.address}`],
    });
  }

  const brand = claimedBrand(from);
  if (brand) {
    add({
      id: 'brand', severity: 'serious', points: 28, technique: impersonation,
      title: `Claims to be ${brand.name}, but isn’t sent from its domain`,
      detail: `The address uses ${from.domain}, which isn’t a known ${brand.name} domain.`,
      evidence: [`${from.name} <${from.address}>`],
    });
  }

  const unicode = toUnicodeHost(from.org);
  const fake = lookalike(from.org, unicode, own, args.recipientDomains);
  if (fake) {
    const sure = fake.how !== 'ending';
    const how = { swap: 'swaps in characters that look alike', typo: 'is one letter away from the real name', contains: 'adds words around the real name', ending: 'uses the real name with a different ending' }[fake.how];
    add({
      id: 'lookalike', severity: sure ? 'serious' : 'warning', points: sure ? 32 : 12, technique: impersonation,
      title: `The sender’s domain imitates ${fake.of}`, detail: `It ${how}.${sure ? '' : ' It may be a genuine regional site.'}`,
      evidence: [unicode === from.org ? from.org : `${from.org}, which displays as ${unicode}`],
    });
  } else if (unicode !== from.org) {
    add({ id: 'sender-punycode', severity: 'warning', points: 10, title: 'The sender’s domain uses non-Latin characters', detail: 'That’s normal for many languages, and also a way to fake familiar names.', evidence: [`${from.org}, which displays as ${unicode}`] });
  }

  if (own.includes(from.org) && auth.dmarc.result !== 'pass' && ![auth.spf, auth.dkim].some((c) => c.result === 'pass' && c.aligned)) {
    const failed = [auth.dmarc, auth.spf].some((c) => c.result === 'fail');
    if (failed) {
      add({
        id: 'own-domain', severity: 'critical', points: 45, technique: impersonation,
        title: 'Someone is forging your own domain', detail: `It claims to come from ${from.domain}, which you listed as yours, but it failed authentication.`,
      });
    }
  }

  const person = options.protectedNames.find((n) => n.trim() && words(n) === words(from.name));
  if (person && !own.includes(from.org)) {
    add({
      id: 'protected-name', severity: 'serious', points: 35, technique: impersonation,
      title: `Uses the name of ${person} from an outside address`, detail: 'This person is on your protected list. Contact them another way before replying.',
      evidence: [from.address],
    });
  }

  const elsewhere = replyTo.filter((r) => r.org && r.org !== from.org);
  if (elsewhere.length) {
    const free = elsewhere.some((r) => freeMail.has(r.org)) && !freeMail.has(from.org);
    const trusted = isVouched(auth);
    add({
      id: 'reply-to', severity: free ? 'serious' : trusted ? 'info' : 'warning', points: free ? 24 : trusted ? 3 : 12,
      title: free ? 'Replies go to a personal mailbox' : 'Replies go to a different domain',
      detail: free ? 'The sender looks like an organisation, but your reply would go to a free email account.' : 'Mailing services do this, and so do scammers who can’t receive mail at the address they fake.',
      evidence: elsewhere.map((r) => `From ${from.org}, replies to ${r.address}`),
    });
  }

  const bounce = orgDomain(args.returnPath.split('@')[1] ?? '');
  if (bounce && bounce !== from.org && auth.dmarc.result !== 'pass') {
    add({
      id: 'return-path', severity: 'info', points: 4, title: 'Bounces go to a different domain',
      detail: 'Common for mailing services, but worth noting when nothing else proves the sender.', evidence: [`From ${from.org}, bounces to ${bounce}`],
    });
  }
  return out;
}
