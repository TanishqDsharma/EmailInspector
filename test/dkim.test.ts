import { generateKeyPairSync } from 'node:crypto';
import nodemailer from 'nodemailer';
import { beforeAll, describe, expect, it } from 'vitest';
import { analyze, type Resolver } from '../src/engine';
import { canonicalBody } from '../src/engine/dkim';
import { zone } from './helpers';

// nodemailer has its own DKIM code, so agreeing with it is an independent check.
const { privateKey, publicKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
const record = (type: 'spki' | 'pkcs1') => `v=DKIM1; k=rsa; p=${(publicKey.export({ type, format: 'der' }) as Buffer).toString('base64')}`;
const dns = (key = record('spki')): Resolver => zone({
  's1._domainkey.sender.example': { txt: [key] },
  '_dmarc.sender.example': { txt: ['v=DMARC1; p=reject'] },
});

async function send(extra: Record<string, unknown> = {}): Promise<string> {
  const transport = nodemailer.createTransport({
    streamTransport: true, buffer: true, newline: 'windows',
    dkim: { domainName: 'sender.example', keySelector: 's1', privateKey: privateKey.export({ type: 'pkcs8', format: 'pem' }) as string },
  });
  const info = await transport.sendMail({
    from: '"Zoë  Sender" <zoe@sender.example>', to: 'you@receiver.example',
    subject: 'A rather long subject line with ünïcödé that has to be folded across several header lines to fit',
    text: 'Hello   there \r\n\r\nTrailing spaces here   \r\n\r\n\r\n', html: '<p>Hello <b>there</b></p>', ...extra,
  });
  return (info.message as unknown as Buffer).toString('latin1');
}
const toBytes = (s: string) => new Uint8Array(Buffer.from(s, 'latin1'));
const check = async (raw: string, resolver?: Resolver) =>
  (await analyze({ data: toBytes(raw) }, { liveDns: !!resolver }, { resolver })).report;

let raw: string;
beforeAll(async () => { raw = await send(); });

describe('DKIM', () => {
  it('accepts a genuine signature and uses it for DMARC', async () => {
    const { authentication: a } = await check(raw, dns());
    expect(a.signatures[0]).toMatchObject({ bodyHash: 'match', signature: 'valid', domain: 'sender.example' });
    expect(a.dkim).toMatchObject({ result: 'pass', aligned: true, source: 'verified' });
    expect(a.dmarc).toMatchObject({ result: 'pass', policy: 'reject' });
  });
  it('accepts keys published in the bare RSA format', async () => {
    const { authentication: a } = await check(raw, dns(record('pkcs1')));
    expect(a.signatures[0]!.signature).toBe('valid');
  });
  it('checks the body hash without any DNS', async () => {
    const { authentication: a } = await check(raw);
    expect(a.signatures[0]).toMatchObject({ bodyHash: 'match', signature: 'not-checked' });
  });
  it('notices a changed body', async () => {
    const r = await check(raw.replace('<b>there</b>', '<b>where</b>'), dns());
    expect(r.authentication.signatures[0]!.bodyHash).toBe('mismatch');
    expect(r.authentication.dkim.result).toBe('fail');
    // No route means no IP address, so SPF, and therefore DMARC, can't be settled.
    expect(r.authentication.dmarc.result).toBe('unknown');
  });
  it('fails DMARC once SPF and DKIM have both failed', async () => {
    const routed = `Return-Path: <zoe@sender.example>\r\nReceived: from x.example (x.example [192.0.2.66]) by mx.receiver.example with ESMTPS id 1; Tue, 17 Nov 2026 09:00:00 +0000\r\n${raw.replace('<b>there</b>', '<b>where</b>')}`;
    const base = dns();
    const { authentication: a, verdict } = await check(routed, { ...base, txt: async (n) => (n === 'sender.example' ? ['v=spf1 ip4:192.0.2.1 -all'] : base.txt(n)) });
    expect([a.spf.result, a.dkim.result, a.dmarc.result]).toEqual(['fail', 'fail', 'fail']);
    expect(verdict).not.toBe('clear');
  });
  it('notices a changed signed header', async () => {
    const { authentication: a } = await check(raw.replace('zoe@sender.example', 'eve@sender.example'), dns());
    expect(a.signatures[0]).toMatchObject({ bodyHash: 'match', signature: 'invalid' });
  });
  it('treats a missing key as unknown, not as forgery', async () => {
    const { authentication: a } = await check(raw, zone({ '_dmarc.sender.example': { txt: ['v=DMARC1; p=none'] } }));
    expect(a.signatures[0]!.signature).toBe('no-key');
    expect(a.dkim.result).not.toBe('fail');
  });
  it('rejects a signature made with another key', async () => {
    const other = generateKeyPairSync('rsa', { modulusLength: 2048 }).publicKey.export({ type: 'spki', format: 'der' }) as Buffer;
    const { authentication: a } = await check(raw, dns(`v=DKIM1; p=${other.toString('base64')}`));
    expect(a.signatures[0]!.signature).toBe('invalid');
  });
  it('canonicalises bodies as RFC 6376 section 3.4.5 shows', () => {
    const body = ' C \r\nD \t E\r\n\r\n\r\n';
    expect(canonicalBody(body, true)).toBe(' C\r\nD E\r\n');
    expect(canonicalBody(body, false)).toBe(' C \r\nD \t E\r\n');
    expect(canonicalBody('', false)).toBe('\r\n');
    expect(canonicalBody('', true)).toBe('');
  });
});
