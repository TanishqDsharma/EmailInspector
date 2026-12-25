import { fromBinary, toBinary, type Source } from './source';
import type { DkimSignature, RawHeader, Resolver } from './types';

export function parseTags(value: string): Record<string, string> {
  const tags: Record<string, string> = {};
  for (const part of value.split(';')) {
    const eq = part.indexOf('=');
    if (eq > 0) tags[part.slice(0, eq).trim()] ??= part.slice(eq + 1).trim();
  }
  return tags;
}

const squash = (text: string) => text.replace(/\s+/g, '');

function relaxHeader(raw: string): string {
  const colon = raw.indexOf(':');
  const value = raw.slice(colon + 1).replace(/\r\n(?=[ \t])/g, '').replace(/[ \t]+/g, ' ').trim();
  return `${raw.slice(0, colon).trim().toLowerCase()}:${value}`;
}

export function canonicalBody(body: string, relaxed: boolean): string {
  let out = body;
  if (relaxed) out = out.replace(/[ \t]+/g, ' ').replace(/ (?=\r\n|$)/g, '');
  let end = out.length;
  while (out.startsWith('\r\n', end - 2) && end >= 2) end -= 2;
  out = out.slice(0, end);
  return out || !relaxed ? `${out}\r\n` : '';
}

const decode64 = (text: string) => fromBinary(atob(squash(text)));

/** Picks the headers a signature covers: repeated names are consumed from the bottom up. */
function signedText(headers: RawHeader[], names: string[], own: RawHeader, relaxed: boolean): string {
  const pool = [...headers];
  const lines: string[] = [];
  for (const name of names) {
    let at = -1;
    for (let i = pool.length - 1; i >= 0; i--) if (pool[i]!.name.toLowerCase() === name) { at = i; break; }
    if (at < 0) continue;
    const [header] = pool.splice(at, 1);
    lines.push(relaxed ? relaxHeader(header!.raw) : header!.raw);
  }
  const colon = own.raw.indexOf(':') + 1;
  const blank = own.raw.slice(0, colon) + own.raw.slice(colon).split(';')
    .map((tag) => (/^\s*b\s*=/.test(tag) ? tag.slice(0, tag.indexOf('=') + 1) : tag)).join(';');
  lines.push(relaxed ? relaxHeader(blank) : blank);
  return lines.join('\r\n');
}

/** Wraps a bare RSA key in the envelope WebCrypto expects, when it isn't already. */
async function importKey(bytes: Uint8Array<ArrayBuffer>, kind: string): Promise<CryptoKey> {
  if (kind === 'ed25519') return crypto.subtle.importKey('raw', bytes, { name: 'Ed25519' }, false, ['verify']);
  const algorithm = { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' };
  try {
    return await crypto.subtle.importKey('spki', bytes, algorithm, false, ['verify']);
  } catch {
    const len = (n: number) => (n < 128 ? [n] : n < 256 ? [0x81, n] : [0x82, n >> 8, n & 255]);
    const oid = [0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00];
    const inner = [0x03, ...len(bytes.length + 1), 0x00, ...bytes];
    const spki = new Uint8Array([0x30, ...len(oid.length + inner.length), ...oid, ...inner]);
    return crypto.subtle.importKey('spki', spki, algorithm, false, ['verify']);
  }
}

async function inspect(own: RawHeader, source: Source, dns?: Resolver): Promise<DkimSignature> {
  const tags = parseTags(own.value);
  const algorithm = (tags.a ?? '').toLowerCase();
  const [headMode = 'simple', bodyMode = 'simple'] = (tags.c ?? 'simple/simple').toLowerCase().split('/');
  const signedHeaders = (tags.h ?? '').split(':').map((n) => n.trim().toLowerCase()).filter(Boolean);
  const out: DkimSignature = {
    domain: (tags.d ?? '').toLowerCase(), selector: tags.s ?? '', algorithm, signedHeaders,
    bodyHash: 'no-body', signature: 'not-checked',
    partialBody: tags.l !== undefined,
    expired: tags.x ? Number(tags.x) * 1000 < Date.now() : false,
  };
  const supported = algorithm === 'rsa-sha256' || algorithm === 'ed25519-sha256';
  if (source.hasBody) {
    if (!supported) out.bodyHash = 'unsupported';
    else {
      let body = canonicalBody(source.body, bodyMode === 'relaxed');
      if (tags.l && /^\d+$/.test(tags.l)) body = body.slice(0, Number(tags.l));
      const hash = btoa(toBinary(new Uint8Array(await crypto.subtle.digest('SHA-256', fromBinary(body)))));
      out.bodyHash = hash === squash(tags.bh ?? '') ? 'match' : 'mismatch';
    }
  }
  if (!supported) {
    out.signature = 'unsupported';
    out.note = algorithm === 'rsa-sha1' ? 'Uses SHA-1, which mail servers no longer accept' : `Unknown algorithm “${algorithm}”`;
    return out;
  }
  if (!dns) return out;
  try {
    const records = await dns.txt(`${out.selector}._domainkey.${out.domain}`);
    const key = records.map(parseTags).find((t) => t.p !== undefined && (!t.v || t.v === 'DKIM1'));
    if (!key || !squash(key.p!)) {
      out.signature = 'no-key';
      out.note = key ? 'The signing key has been revoked' : 'The signing key is no longer published. Senders replace keys, so this is common for older mail';
      return out;
    }
    const kind = algorithm.split('-')[0]!;
    if ((key.k ?? 'rsa').toLowerCase() !== kind) {
      out.signature = 'invalid';
      out.note = 'The published key is a different type from the signature';
      return out;
    }
    const data = signedText(source.headers, signedHeaders, own, headMode === 'relaxed');
    const cryptoKey = await importKey(decode64(key.p!), kind);
    let bytes = fromBinary(data);
    if (kind === 'ed25519') bytes = new Uint8Array(await crypto.subtle.digest('SHA-256', bytes));
    const name = kind === 'ed25519' ? 'Ed25519' : 'RSASSA-PKCS1-v1_5';
    const valid = await crypto.subtle.verify(name, cryptoKey, decode64(tags.b ?? ''), bytes);
    out.signature = valid ? 'valid' : 'invalid';
  } catch (error) {
    out.signature = 'error';
    out.note = error instanceof Error ? error.message : 'The signature could not be checked';
  }
  return out;
}

export const readSignatures = (source: Source, dns?: Resolver): Promise<DkimSignature[]> =>
  Promise.all(source.headers.filter((h) => h.name.toLowerCase() === 'dkim-signature').slice(0, 10).map((h) => inspect(h, source, dns)));
