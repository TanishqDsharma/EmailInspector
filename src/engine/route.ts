import { ipKind, isExternal, orgDomain } from './net';
import type { Finding, Hop } from './types';

type Clause = { words: string[]; comments: string[] };

/** Splits a Received header into its clauses, keeping nested (comments) apart from values. */
function clauses(value: string): Record<string, Clause> {
  const out: Record<string, Clause> = {};
  let current: Clause | null = null;
  let depth = 0;
  let word = '';
  let comment = '';
  const flush = () => {
    if (!word) return;
    const key = word.toLowerCase();
    if (/^(from|by|with|id|for|via)$/.test(key) && !out[key]) {
      current = out[key] = { words: [], comments: [] };
    } else current?.words.push(word);
    word = '';
  };
  for (const ch of value) {
    if (ch === '(') {
      if (depth++ === 0) { flush(); comment = ''; continue; }
    } else if (ch === ')' && depth > 0) {
      if (--depth === 0) { (current as Clause | null)?.comments.push(comment.trim()); continue; }
    }
    if (depth > 0) comment += ch;
    else if (/\s/.test(ch)) flush();
    else word += ch;
  }
  flush();
  return out;
}

function findIp(text: string): string | undefined {
  const bracketed = [...text.matchAll(/\[(?:IPv6:)?([0-9a-f:.]+)\]/gi)].map((m) => m[1]!);
  const bare = text.match(/(?<![\w.:-])(?:\d{1,3}(?:\.\d{1,3}){3}|[0-9a-f]{0,4}(?::[0-9a-f]{0,4}){2,7})(?![\w:-])/gi) ?? [];
  return [...bracketed, ...bare].find((ip) => ipKind(ip));
}

function parseHop(raw: string): Omit<Hop, 'index' | 'delay'> {
  const cut = raw.lastIndexOf(';');
  const when = cut >= 0 ? raw.slice(cut + 1).replace(/\([^)]*\)/g, '').trim() : '';
  const time = when ? Date.parse(when) : NaN;
  const part = clauses(cut >= 0 ? raw.slice(0, cut) : raw);
  const from = part.from;
  const origin = from ? [...from.words, ...from.comments].join(' ') : '';
  const ip = from ? findIp(from.comments.join(' ')) ?? findIp(origin) : undefined;
  const helo = from?.words[0]?.replace(/^\[|\]$/g, '');
  const rdns = from?.comments.join(' ').match(/(?<![\w@.=-])((?:[a-z0-9_-]+\.)+[a-z][a-z0-9-]+)\.?(?![\w@=-])/i)?.[1];
  const protocol = part.with?.words.join(' ') || undefined;
  const everything = [protocol, ...Object.values(part).flatMap((c) => c.comments)].join(' ');
  const encrypted = /\b(?:UTF8)?(?:E?SMTP|LMTP)SA?\b|\bHTTPS\b|\bTLS|cipher/i.test(everything)
    ? true
    : protocol && /SMTP|LMTP/i.test(protocol) ? false : null;
  return {
    helo, rdns, ip, protocol, encrypted,
    ipKind: ip ? ipKind(ip) ?? undefined : undefined,
    by: part.by?.words[0],
    id: part.id?.words[0],
    recipient: part.for?.words[0]?.replace(/[<>]/g, ''),
    date: Number.isNaN(time) ? undefined : new Date(time).toISOString(),
    raw,
  };
}

/** Returns hops in the order the message travelled: origin first, your mailbox last. */
export function readRoute(received: string[]): Hop[] {
  const hops = received.map(parseHop).reverse().map((hop, index): Hop => ({ ...hop, index }));
  let previous: number | undefined;
  for (const hop of hops) {
    if (!hop.date) continue;
    const now = Date.parse(hop.date);
    if (previous !== undefined) hop.delay = Math.round((now - previous) / 1000);
    previous = now;
  }
  return hops;
}

/** The hop where the message entered the receiving side, closest to the mailbox. */
export function entryHop(hops: Hop[]): Hop | undefined {
  const outside = [...hops].reverse().filter((h) => h.ip && isExternal(h.ipKind));
  return outside.find((h) => orgDomain(h.rdns ?? h.helo ?? '') !== orgDomain(h.by ?? '')) ?? outside[0];
}

export function formatDelay(seconds: number): string {
  const s = Math.abs(seconds);
  if (s < 60) return `${s}s`;
  if (s < 3600) return `${Math.round(s / 60)} min`;
  if (s < 86400) return `${(s / 3600).toFixed(1).replace(/\.0$/, '')} h`;
  return `${(s / 86400).toFixed(1).replace(/\.0$/, '')} days`;
}

export function routeFindings(hops: Hop[], date?: string): Finding[] {
  const out: Finding[] = [];
  const slow = hops.filter((h) => (h.delay ?? 0) > 6 * 3600);
  if (slow.length) {
    out.push({
      id: 'route-delay', category: 'route', severity: 'info', points: 2,
      title: 'Delivery stalled on the way',
      detail: 'One server held the message for over six hours. That can be an overloaded or compromised sender, or ordinary greylisting.',
      evidence: slow.map((h) => `${h.by ?? 'Unknown server'}: ${formatDelay(h.delay!)}`),
    });
  }
  const backwards = hops.filter((h) => (h.delay ?? 0) < -300);
  if (backwards.length) {
    out.push({
      id: 'route-clock', category: 'route', severity: 'warning', points: 6,
      title: 'Timestamps run backwards',
      detail: 'A later server recorded an earlier time than the one before it. A wrong clock can cause this, and so can forged Received lines.',
      evidence: backwards.map((h) => `${h.by ?? 'Unknown server'}: ${formatDelay(h.delay!)} earlier than the previous hop`),
    });
  }
  const entry = entryHop(hops);
  if (entry?.encrypted === false) {
    out.push({
      id: 'route-plaintext', category: 'route', severity: 'info', points: 2,
      title: 'Delivered without encryption',
      detail: 'The outside server handed the message over without TLS. Most established senders encrypt delivery.',
      evidence: [`${entry.helo ?? entry.ip} to ${entry.by ?? 'your mail server'} using ${entry.protocol}`],
    });
  }
  const first = hops.find((h) => h.date);
  if (date && first?.date) {
    const gap = (Date.parse(first.date) - Date.parse(date)) / 3600_000;
    if (Math.abs(gap) > 24) {
      out.push({
        id: 'route-date', category: 'route', severity: 'warning', points: 6,
        title: 'The Date header doesn’t match the journey',
        detail: 'The date shown to the reader is more than a day away from when servers handled the message.',
        evidence: [`Shown to the reader: ${date}`, `First server: ${first.date}`],
      });
    }
  }
  return out;
}
