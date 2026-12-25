import { getDomain, parse as parseDomain } from 'tldts';
import type { IpKind } from './types';

/** Registrable domain, treating shared hosts such as github.io as separate owners. */
export function orgDomain(host: string): string {
  const clean = host.trim().toLowerCase().replace(/\.$/, '');
  if (!clean) return '';
  return getDomain(clean, { allowPrivateDomains: true }) ?? clean;
}

/** Decides whether "name.ending" in running text is an address and not a missing space. */
export function isWebAddress(host: string, hasPath: boolean): boolean {
  const { isIcann, domain, publicSuffix } = parseDomain(host);
  return !!isIcann && !!domain && (hasPath || /^www\./i.test(host) || (publicSuffix ?? '').length > 2);
}

export function parseIp(input: string): { version: 4 | 6; value: bigint } | null {
  const ip = input.trim().replace(/^\[|\]$/g, '').replace(/^ipv6:/i, '').replace(/%.*$/, '');
  const v4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(ip);
  if (v4) {
    const parts = v4.slice(1).map(Number);
    if (parts.some((n) => n > 255)) return null;
    return { version: 4, value: parts.reduce((acc, n) => (acc << 8n) | BigInt(n), 0n) };
  }
  if (!ip.includes(':') || !/^[0-9a-f:.]+$/i.test(ip)) return null;
  let text = ip;
  const tail = /^(.*:)(\d+\.\d+\.\d+\.\d+)$/.exec(text);
  if (tail) {
    const inner = parseIp(tail[2]!);
    if (!inner) return null;
    text = `${tail[1]}${(inner.value >> 16n).toString(16)}:${(inner.value & 0xffffn).toString(16)}`;
  }
  const halves = text.split('::');
  if (halves.length > 2) return null;
  const left = halves[0] ? halves[0].split(':') : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(':') : [];
  const missing = 8 - left.length - right.length;
  if (halves.length === 1 ? missing !== 0 : missing < 1) return null;
  const groups = [...left, ...Array<string>(halves.length === 2 ? missing : 0).fill('0'), ...right];
  if (groups.some((g) => !/^[0-9a-f]{1,4}$/i.test(g))) return null;
  const value = groups.reduce((acc, g) => (acc << 16n) | BigInt(parseInt(g, 16)), 0n);
  if (value >> 32n === 0xffffn) return { version: 4, value: value & 0xffffffffn };
  return { version: 6, value };
}

export function inCidr(ip: string, cidr: string): boolean {
  const [base = '', len] = cidr.split('/');
  const a = parseIp(ip);
  const b = parseIp(base);
  if (!a || !b || a.version !== b.version) return false;
  const width = a.version === 4 ? 32 : 128;
  const bits = len === undefined || len === '' ? width : Number(len);
  if (!Number.isInteger(bits) || bits < 0 || bits > width) return false;
  const shift = BigInt(width - bits);
  return a.value >> shift === b.value >> shift;
}

const ranges: [string, IpKind][] = [
  ['10.0.0.0/8', 'private'], ['172.16.0.0/12', 'private'], ['192.168.0.0/16', 'private'],
  ['100.64.0.0/10', 'private'], ['127.0.0.0/8', 'loopback'], ['169.254.0.0/16', 'link-local'],
  ['0.0.0.0/8', 'reserved'], ['192.0.2.0/24', 'reserved'], ['198.51.100.0/24', 'reserved'],
  ['203.0.113.0/24', 'reserved'], ['224.0.0.0/3', 'reserved'],
  ['::1/128', 'loopback'], ['::/128', 'reserved'], ['fc00::/7', 'private'], ['fe80::/10', 'link-local'],
  ['2001:db8::/32', 'reserved'], ['ff00::/8', 'reserved'],
];

export function ipKind(ip: string): IpKind | null {
  if (!parseIp(ip)) return null;
  return ranges.find(([cidr]) => inCidr(ip, cidr))?.[1] ?? 'public';
}

/** Is this address outside the local network? Documentation ranges count, so samples work. */
export const isExternal = (kind?: IpKind | null) => kind === 'public' || kind === 'reserved';

/** Decodes one punycode label (RFC 3492). Returns the input when it is malformed. */
function decodeLabel(label: string): string {
  if (!label.startsWith('xn--')) return label;
  const input = label.slice(4);
  const split = input.lastIndexOf('-');
  const out = split > 0 ? [...input.slice(0, split)].map((c) => c.codePointAt(0)!) : [];
  let n = 128, i = 0, bias = 72;
  for (let pos = split > 0 ? split + 1 : 0; pos < input.length;) {
    const start = i;
    for (let w = 1, k = 36; ; k += 36) {
      const code = input.charCodeAt(pos++);
      const digit = code >= 48 && code <= 57 ? code - 22 : code >= 97 && code <= 122 ? code - 97 : -1;
      if (digit < 0) return label;
      i += digit * w;
      const t = k <= bias ? 1 : k >= bias + 26 ? 26 : k - bias;
      if (digit < t) break;
      w *= 36 - t;
    }
    const size = out.length + 1;
    let delta = start === 0 ? Math.floor((i - start) / 700) : (i - start) >> 1;
    delta += Math.floor(delta / size);
    let k = 0;
    for (; delta > 455; k += 36) delta = Math.floor(delta / 35);
    bias = k + Math.floor((36 * delta) / (delta + 38));
    n += Math.floor(i / size);
    i %= size;
    if (n > 0x10ffff) return label;
    out.splice(i++, 0, n);
  }
  return String.fromCodePoint(...out);
}

export const toUnicodeHost = (host: string) => host.toLowerCase().split('.').map(decodeLabel).join('.');

/** Makes a URL, address or IP safe to paste into a ticket or chat. */
export function defang(value: string): string {
  return value.replace(/^http/i, 'hxxp').replace(/\./g, '[.]').replace(/@/g, '[@]');
}
