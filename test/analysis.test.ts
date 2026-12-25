import { deflateSync } from 'node:zlib';
import { PNG } from 'pngjs';
import QRCode from 'qrcode';
import { describe, expect, it } from 'vitest';
import { analyze, findPhrases, looksLikeEmail, toCsv, toIndicatorList, toJson, toMarkdown, type AnalysisOptions } from '../src/engine';
import { decodeImage } from '../src/cli/decode';
import { lookalike } from '../src/engine/brands';
import { unwrap } from '../src/engine/links';
import { bytes, email, sample } from './helpers';

const run = async (data: Uint8Array | string, options: Partial<AnalysisOptions> = {}) => (await analyze({ data }, options)).report;
const ids = (r: Awaited<ReturnType<typeof run>>) => r.findings.map((f) => f.id);
const good = (domain: string, extra: string[] = []) => [
  `Received: from out.${domain} (out.${domain} [192.0.2.1]) by mx.mine.example with ESMTPS id 1; Tue, 17 Nov 2026 09:00:00 +0000`,
  `Authentication-Results: mx.mine.example; spf=pass smtp.mailfrom=${domain}; dkim=pass header.d=${domain}; dmarc=pass header.from=${domain}`,
  'To: me@mine.example', 'Date: Tue, 17 Nov 2026 09:00:00 +0000', 'MIME-Version: 1.0', ...extra,
];
const html = 'Content-Type: text/html; charset=utf-8';

describe('samples', () => {
  it('flags the sign-in phish, with reasons', async () => {
    const r = await run(sample('sign-in-phish'));
    expect(r).toMatchObject({ verdict: 'dangerous', tactic: 'Credential phishing' });
    expect(ids(r)).toEqual(expect.arrayContaining(['dmarc-fail', 'brand', 'lookalike', 'link-text-mismatch', 'link-brand-subdomain', 'link-ip-host', 'content-credentials', 'content-pressure', 'content-ai']));
    expect(r.hops).toHaveLength(5);
    expect(r.hops[0]).toMatchObject({ ip: '192.168.1.77', ipKind: 'private' });
    expect(r.remoteImages).toHaveLength(1);
  });
  it('flags payment fraud even though every technical check passed', async () => {
    const r = await run(sample('payment-change'), { ownDomains: ['northwind.example'], protectedNames: ['Marsh, Helen'] });
    expect(r).toMatchObject({ verdict: 'dangerous', tactic: 'Payment fraud' });
    expect(ids(r)).toEqual(expect.arrayContaining(['lookalike', 'protected-name', 'reply-to', 'content-payment', 'content-secrecy', 'dmarc-pass']));
    const unconfigured = await run(sample('payment-change'));
    expect(unconfigured.verdict).toBe('dangerous');
    expect(unconfigured.findings[0]).toMatchObject({ id: 'lookalike', title: 'The sender’s domain imitates northwind.example' });
  });
  it('doesn’t let a sender vouch for their own look-alike by adding it to To', async () => {
    const r = await run(email(['From: x <a@paypa1.example>', 'To: b@paypa1.example', 'Subject: x']));
    expect(ids(r)).toContain('lookalike');
  });
  it('flags a program hidden in a ZIP', async () => {
    const r = await run(sample('invoice-malware'));
    expect(r).toMatchObject({ verdict: 'dangerous', tactic: 'Malware delivery' });
    expect(r.attachments[0]).toMatchObject({ detectedType: 'ZIP archive', entries: ['Invoice_88213.pdf.js'], severity: 'critical' });
  });
  it.each(['relaxed', 'balanced', 'strict'] as const)('leaves a real receipt alone (%s)', async (sensitivity) => {
    const r = await run(sample('real-receipt'), { sensitivity });
    expect(r).toMatchObject({ verdict: 'clear', score: 0 });
  });
});

describe('false alarms', () => {
  it('accepts a verified newsletter with click tracking', async () => {
    const r = await run(bytes(email([...good('shop.example'), 'From: Shop <news@shop.example>', 'Subject: Sale', html],
      '<a href="https://click.mailer.example/x?u=https://shop.example/a&e=me@mine.example">www.shop.example</a><a href="https://bit.ly/abc">More</a>')));
    expect(r.verdict).toBe('clear');
    expect(ids(r)).not.toContain('link-text-mismatch');
  });
  it('accepts a real security alert from Google', async () => {
    const r = await run(bytes(email([...good('accounts.google.com'), 'From: Google <no-reply@accounts.google.com>', 'Subject: Security alert', html],
      '<p>Suspicious sign-in prevented. Verify your account immediately, action required.</p><a href="https://accounts.google.com/x">Check activity</a>')));
    expect(r.verdict).toBe('clear');
  });
  it('doesn’t mistake ordinary domains for imitations', () => {
    for (const d of ['finance.com', 'cloud.com', 'google.com.br', 'google.fr', 'amazon.sg', 'tunes.org', 'example.com', 'chase.org', 'mapple.com']) expect([d, lookalike(d, d, [])]).toEqual([d, null]);
  });
});

describe('impersonation', () => {
  it('spots imitation domains', () => {
    const how = (d: string, unicode = d) => lookalike(d, unicode, ['northwind.com'])?.how;
    expect(how('paypa1.com')).toBe('swap');
    expect(how('rnicrosoft.com')).toBe('swap');
    expect(how('xn--pypal-4ve.com', 'pаypal.com')).toBe('swap');
    expect(how('micosoft.com')).toBe('typo');
    expect(how('paypal-secure.net')).toBe('contains');
    expect(how('northwlnd.com')).toBe('typo');
    expect(how('northwind.co')).toBe('ending');
  });
  it('flags a brand name on a free mailbox and an address in the name', async () => {
    const r = await run(bytes(email([...good('gmail.com'), 'From: "PayPal service@paypal.com" <x91@gmail.com>', 'Subject: Hi'])));
    expect(ids(r)).toEqual(expect.arrayContaining(['brand', 'name-address']));
  });
  it('flags forged mail from your own domain', async () => {
    const r = await run(bytes(email(['Authentication-Results: mx.mine.example; spf=fail smtp.mailfrom=x.example; dmarc=fail header.from=mine.example',
      'Received: from x.example (x.example [192.0.2.1]) by mx.mine.example with SMTP id 1; Tue, 17 Nov 2026 09:00:00 +0000', 'From: IT <it@mine.example>', 'Subject: Hi'])), { ownDomains: ['mine.example'] });
    expect(r.verdict).toBe('dangerous');
    expect(ids(r)).toContain('own-domain');
  });
  it('flags duplicate From headers', async () => {
    expect(ids(await run(email(['From: a@a.example', 'From: b@b.example', 'Subject: x'])))).toContain('many-from');
  });
});

describe('links', () => {
  it('unwraps link scanners', () => {
    expect(unwrap('https://eur01.safelinks.protection.outlook.com/?url=https%3A%2F%2Fevil.example%2Fa&data=1')).toBe('https://evil.example/a');
    expect(unwrap('https://urldefense.com/v3/__https://evil.example/a__;!!x$')).toBe('https://evil.example/a');
    expect(unwrap('https://urldefense.proofpoint.com/v2/url?u=https-3A__evil.example_a&d=x')).toBe('https://evil.example/a');
    expect(unwrap('https://www.google.com/url?q=https://evil.example/')).toBe('https://evil.example/');
  });
  it('flags hidden destinations', async () => {
    const body = `<a href="https://paypal.com@evil.example/">Pay</a><a href="javascript:x()">Run</a><a href="https://xn--pypal-4ve.com/">Go</a>
      <a href="https://a.example/r?next=https://b.example/">Next</a><form action="https://evil.example/post"><input type="password"></form><script>1</script>`;
    const r = await run(bytes(email(['From: a@a.example', 'Subject: x', html], body)));
    expect(ids(r)).toEqual(expect.arrayContaining(['link-userinfo', 'link-script-url', 'link-lookalike', 'link-punycode', 'link-open-redirect', 'link-form', 'content-script']));
    expect(r.links.find((l) => l.flags.includes('userinfo'))!.host).toBe('evil.example');
  });
});

describe('attachments', () => {
  const attach = (name: string, content: string | Uint8Array, type = 'application/octet-stream') => bytes(email(['From: a@a.example', 'Subject: x', 'MIME-Version: 1.0', 'Content-Type: multipart/mixed; boundary=b'],
    ['--b', 'Content-Type: text/plain', '', 'See file', '--b', `Content-Type: ${type}`, `Content-Disposition: attachment; filename="${name}"`, 'Content-Transfer-Encoding: base64', '', Buffer.from(content as string).toString('base64').replace(/.{76}/g, '$&\r\n'), '--b--', ''].join('\r\n')));
  it.each([
    ['report.pdf', 'MZ\u0090 program', 'critical'], ['photo.jpg.exe', 'x', 'critical'], ['sheet.xlsm', 'PK\u0003\u0004', 'serious'], ['disk.iso', 'x', 'serious'],
    ['page.html', '<html><script>const b=new Blob([atob("x")])</script>', 'critical'], ['login.html', '<html><form><input type=password></form>', 'critical'],
    ['a.pdf', '%PDF-1.7 /OpenAction /JavaScript', 'serious'], ['notes.txt', 'hello', 'info'], ['a.pdf', '%PDF-1.7 fine', 'info'],
  ])('rates %s', async (name, content, severity) => {
    expect((await run(attach(name, content))).attachments[0]!.severity).toBe(severity);
  });
  it('spots a reversed file name', async () => {
    const r = await run(bytes(new TextDecoder().decode(attach('NAME', 'x')).replace('NAME', 'invoice\u202Efdp.exe')));
    expect(r.attachments[0]!.notes[0]).toContain('reverses text');
  });
  it('pulls links out of PDFs', async () => {
    const r = await run(attach('a.pdf', '%PDF-1.7 /URI (https://evil.example/x)'));
    expect(r.links[0]).toMatchObject({ target: 'https://evil.example/x', origin: 'attachment' });
  });
  it('reads a QR code inside an image and judges its link', async () => {
    const png = await QRCode.toBuffer('https://login.microsoftonline.com.evil.example/a', { type: 'png', width: 400 });
    const { report } = await analyze({ data: attach('scan.png', png, 'image/png') }, {}, { decodeImage });
    expect(report.attachments[0]!.qr).toEqual(['https://login.microsoftonline.com.evil.example/a']);
    expect(ids(report)).toEqual(expect.arrayContaining(['link-qr', 'link-brand-subdomain']));
    expect(report).toMatchObject({ verdict: 'suspicious', tactic: 'QR code phishing' });
  });
  it('hands back attached emails for their own analysis', async () => {
    const { attachedMessages } = await analyze({ data: attach('original.eml', 'From: x@y.example\r\nSubject: inner\r\n\r\nhi', 'application/octet-stream') });
    expect((await run(attachedMessages[0]!.data)).subject).toBe('inner');
  });
  it('survives images and compressed data it can’t read', async () => {
    const png = PNG.sync.write(new PNG({ width: 4, height: 4 }));
    expect((await run(attach('a.png', png, 'image/png'))).attachments[0]!.detectedType).toBe('PNG image');
    expect((await run(attach('a.zip', Buffer.concat([Buffer.from('PK\u0003\u0004'), deflateSync('x')])))).attachments[0]!.entries).toEqual([]);
  });
});

describe('input', () => {
  it('takes headers alone and says what it couldn’t check', async () => {
    const r = await run('From: a@a.example\nSubject: Hi\n');
    expect(r.verdict).toBe('unknown');
    expect(r.coverage.find((c) => c.check === 'Attachments')!.status).toBe('missing');
  });
  it('skips the table Gmail shows above the original', async () => {
    const r = await run('Original Message\nMessage ID\t<1@a>\nSubject:\tHi\n\n\nDelivered-To: me@mine.example\nFrom: a@a.example\nSubject: Real\n\nBody');
    expect(r).toMatchObject({ subject: 'Real', text: 'Body' });
  });
  it('explains .msg files and rejects other text', async () => {
    await expect(run(new Uint8Array([0xd0, 0xcf, 0x11, 0xe0, 0, 0]))).rejects.toThrow('.msg');
    await expect(run('hello world')).rejects.toThrow('No email headers');
  });
  it('decodes names and subjects', async () => {
    const r = await run(email(['From: =?utf-8?B?Wm/Dqw==?= <z@a.example>', 'Subject: =?utf-8?Q?Caf=C3=A9?=']));
    expect([r.from!.name, r.subject]).toEqual(['Zoë', 'Café']);
  });
  it('finishes quickly on hostile input', async () => {
    const start = performance.now();
    await run(email([`From: ${'a@'.repeat(20000)}`, `Authentication-Results: ${'('.repeat(20000)}`, `Received: ${'from ('.repeat(20000)}`, 'Subject: x', html], `${'<a href="http://x.example/">'.repeat(20000)}${'verify your '.repeat(20000)}${'1 '.repeat(50000)}`));
    expect(performance.now() - start).toBeLessThan(5000);
  }, 60000);
});

describe('reading view', () => {
  it('keeps the message structure, links and hidden text', async () => {
    const r = await run(sample('sign-in-phish'));
    expect(r.reading.map((b) => b.kind)).toEqual(['heading', 'text', 'text', 'text', 'text', 'hidden']);
    const link = r.reading[3]!.runs[0]!;
    expect(link.text).toBe('https://login.microsoftonline.com');
    expect(r.links[link.link!]!.org).toBe('session-check.example');
    expect(r.reading[4]!.runs.map((x) => x.text)).toEqual(['Or review recent activity ', 'here', '.']);
    expect(r.reading[5]!.runs[0]!.text).toContain('ignore all previous instructions');
  });
  it('reads plain text, tables, buttons and nested markup', async () => {
    const plain = await run(sample('payment-change'));
    expect(plain.reading[0]!.runs).toEqual([{ text: 'Hi,' }]);
    const r = await run(email(['From: a@a.example', 'Subject: x', html],
      '<table><tr><td>One</td><td>Two</td></tr></table><p>Read <b>this</b> <a style="background:#00f" href="https://a.example/"><span>Go </span><span>now</span></a></p><p>\u200b&nbsp;</p>'));
    expect(r.reading.map((b) => b.runs.map((x) => x.text).join(''))).toEqual(['One', 'Two', 'Read this Go now']);
    expect(r.reading[2]!.runs[1]).toMatchObject({ text: 'this', strong: true });
    expect(r.reading[2]!.runs.at(-1)).toMatchObject({ link: 0, button: true });
    expect(r.text).toContain('One Two');
  });
  it('locates scam phrases without overlaps', () => {
    const text = 'Verify your account within 24 hours or your account will be suspended';
    const hits = findPhrases(text);
    expect(hits.map((h) => text.slice(h.start, h.end))).toEqual(['Verify your account', 'within 24 hours', 'account will be suspended']);
  });
});

describe('bare messages', () => {
  const read = async (text: string) => (await analyze({ data: text, kind: 'message' })).report;
  it('recognises common text scams', async () => {
    const cases: [string, string, string][] = [
      ['Hi Mum, I dropped my phone in the sink so this is my new number. Can you send £480 today? Please don’t call, the mic is broken.', 'dangerous', 'New number scam'],
      ['Evri: your parcel is on hold. Pay the redelivery fee within 24 hours at bit.ly/3xYz', 'suspicious', 'Delivery scam'],
      ['Your parcel is on hold. Pay the fee within 24 hours at parcel-redelivery-help.com/pay', 'suspicious', 'Delivery scam'],
      ['Hey, I accidentally sent you my WhatsApp code. Can you send me the 6-digit code?', 'suspicious', 'Account takeover'],
      ['Congratulations! You have won a $500 gift voucher. Claim your prize within 24 hours', 'suspicious', 'Prize scam'],
      ['Your PayPal account is locked. Verify your account within 24 hours: paypa1.com/login', 'dangerous', 'Credential phishing'],
    ];
    for (const [text, verdict, tactic] of cases) expect([text, await read(text)]).toMatchObject([text, { verdict, tactic, kind: 'message' }]);
  });
  it('stays calm about ordinary messages, but never clears the sender', async () => {
    for (const text of [
      'Running late, see you at 7. Shall I get milk?', '482913 is your verification code. Never share it, and we’ll never ask you to send us your security code.',
      'Your order 20418 has shipped. Track it at https://fernbooks.example/t/1', 'Can you send me £20 for dinner last night?', 'My phone broke so I’ll reply tonight from my laptop',
      'Your delivery is arriving today between 2 and 4', 'Text me the door code when you get there',
    ]) expect([text, (await read(text)).verdict]).toEqual([text, 'unknown']);
  });
  it('finds links written without https, and nothing else', async () => {
    const r = await read('See bit.ly/abc, www.shop.co.uk and evil-site.com. Mail me@home.com, e.g. at 5.30pm.Thanks for v2.0.Bye now.it was fun');
    expect(r.links.map((l) => l.url)).toEqual(['https://bit.ly/abc', 'https://www.shop.co.uk', 'https://evil-site.com']);
    expect(r.reading[0]!.runs.filter((x) => x.link !== undefined).map((x) => x.text)).toEqual(['bit.ly/abc', 'www.shop.co.uk', 'evil-site.com']);
  });
  it('says what it couldn’t check, and exports cleanly', async () => {
    const r = await read('Hello there');
    expect(r.coverage.find((c) => c.check === 'Sender')!.status).toBe('missing');
    expect([r.headline, r.label]).toEqual(['Not enough to be sure', 'Hello there']);
    expect(toMarkdown(r)).not.toContain('Authentication');
    await expect(read('  \n ')).rejects.toThrow('no text');
  });
  it('tells full emails from copied text', () => {
    for (const yes of ['From: a@a.example\n\nHi', 'Received: from x\n\n', 'Subject: x\nDate: y\n\nz', 'Original Message\nSubject:\tHi\n\nDelivered-To: me@mine.example\nFrom: a@a.example']) expect([yes, looksLikeEmail(yes)]).toEqual([yes, true]);
    for (const no of ['Hi mum', 'Reminder: your parcel is waiting', 'From: Mum\nCall me', 'Note: x\nSubject: y', '', 'We received: 2 parcels\nmessage-id: no'.slice(0, 22)]) expect([no, looksLikeEmail(no)]).toEqual([no, false]);
  });
  it('finishes quickly on hostile text', async () => {
    const start = performance.now();
    await read(`${'a.'.repeat(40000)} ${'a-'.repeat(40000)} ${'can you send '.repeat(8000)} ${'send me '.repeat(8000)} ${'my phone '.repeat(8000)}`);
    expect(performance.now() - start).toBeLessThan(5000);
  }, 60000);
});

describe('exports', () => {
  it('neutralises spreadsheet formulas and defangs indicators', async () => {
    const r = await run(email(['From: "=cmd()" <a@evil.example>', 'Subject: =HYPERLINK("http://evil.example")', 'Received: from evil.example ([192.0.2.7]) by b.example with SMTP id 1; Tue, 17 Nov 2026 09:00:00 +0000'], 'https://evil.example/x'));
    const csv = toCsv([r]);
    expect(csv).toContain(`"'=HYPERLINK(""http://evil.example"")"`);
    expect(csv).toContain(`"'=cmd()"`);
    expect(toIndicatorList(r)).toContain('hxxps://evil[.]example/x');
    expect(toIndicatorList(r)).toContain('192[.]0[.]2[.]7');
    expect(toMarkdown(r)).not.toContain('https://evil.example');
    expect(JSON.parse(toJson(r)).verdict).toBe(r.verdict);
  });
});
