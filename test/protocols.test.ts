import { describe, expect, it } from 'vitest';
import { analyze } from '../src/engine';
import { parseAuthResults } from '../src/engine/auth';
import { httpsResolver, joinTxt } from '../src/engine/dns';
import { inCidr, ipKind, orgDomain, parseIp, toUnicodeHost } from '../src/engine/net';
import { readRoute } from '../src/engine/route';
import { checkSpf } from '../src/engine/spf';
import { bytes, email, zone } from './helpers';

const spf = async (record: string, ip: string, extra = {}) =>
  (await checkSpf(ip, 'a@d.example', 'helo.example', zone({ 'd.example': { txt: ['other=1', record] }, ...extra }))).result;

describe('SPF', () => {
  it('matches addresses, networks and qualifiers', async () => {
    expect(await spf('v=spf1 ip4:192.0.2.0/24 -all', '192.0.2.9')).toBe('pass');
    expect(await spf('v=spf1 ip4:192.0.2.0/24 -all', '192.0.3.9')).toBe('fail');
    expect(await spf('v=spf1 ip6:2001:db8::/32 ~all', '2001:db8:5::1')).toBe('pass');
    expect(await spf('v=spf1 ip6:2001:db8::/32 ~all', '192.0.2.1')).toBe('softfail');
    expect(await spf('v=spf1 ?all', '192.0.2.1')).toBe('neutral');
    expect(await spf('v=spf1 ip4:192.0.2.1', '192.0.2.2')).toBe('neutral');
  });
  it('follows include, redirect, a, mx and exists', async () => {
    const extra = {
      'inc.example': { txt: ['v=spf1 ip4:198.51.100.0/24 -all'] },
      'web.example': { a: ['203.0.113.5'] }, 'd.example.': {}, 'mx1.example': { a: ['203.0.113.7'] },
      'm.example': { mx: ['mx1.example'] }, '9.2.0.192.ok.example': { a: ['127.0.0.2'] },
    };
    expect(await spf('v=spf1 include:inc.example -all', '198.51.100.4', extra)).toBe('pass');
    expect(await spf('v=spf1 include:inc.example ~all', '198.51.101.4', extra)).toBe('softfail');
    expect(await spf('v=spf1 redirect=inc.example', '198.51.101.4', extra)).toBe('fail');
    expect(await spf('v=spf1 a:web.example -all', '203.0.113.5', extra)).toBe('pass');
    expect(await spf('v=spf1 a:web.example/24 -all', '203.0.113.99', extra)).toBe('pass');
    expect(await spf('v=spf1 mx:m.example -all', '203.0.113.7', extra)).toBe('pass');
    expect(await spf('v=spf1 exists:%{ir}.ok.example -all', '192.0.2.9', extra)).toBe('pass');
  });
  it('reports broken records and stops endless loops', async () => {
    expect(await spf('v=spf1 include:d.example -all', '192.0.2.1')).toBe('permerror');
    expect(await spf('v=spf1 include:gone.example -all', '192.0.2.1')).toBe('permerror');
    expect(await spf('v=spf1 nonsense:x -all', '192.0.2.1')).toBe('permerror');
    expect((await checkSpf('192.0.2.1', 'a@none.example', '', zone({}))).result).toBe('none');
    const broken = { ...zone({}), txt: async () => { throw new Error('offline'); } };
    expect((await checkSpf('192.0.2.1', 'a@d.example', '', broken)).result).toBe('temperror');
  });
});

describe('addresses and names', () => {
  it('understands IPv4, IPv6 and mapped forms', () => {
    expect(parseIp('::ffff:192.0.2.1')).toEqual(parseIp('192.0.2.1'));
    expect(parseIp('2001:db8::1')).toEqual(parseIp('2001:0db8:0:0:0:0:0:1'));
    for (const bad of ['1.2.3', '256.1.1.1', '1::2::3', '12:30:45', 'abc', '']) expect(parseIp(bad)).toBeNull();
    expect(inCidr('10.1.2.3', '10.0.0.0/8')).toBe(true);
    expect(['10.0.0.1', '172.20.1.1', '127.0.0.1', 'fe80::1', '8.8.8.8', '::1'].map(ipKind))
      .toEqual(['private', 'private', 'loopback', 'link-local', 'public', 'loopback']);
  });
  it('finds the registrable domain and decodes punycode', () => {
    expect(orgDomain('a.b.example.co.uk')).toBe('example.co.uk');
    expect(orgDomain('evil.github.io')).toBe('evil.github.io');
    expect(toUnicodeHost('xn--mnchen-3ya.de')).toBe('münchen.de');
    expect(toUnicodeHost('xn--80ak6aa92e.com')).toBe('аррӏе.com');
    expect(toUnicodeHost('xn--fiqs8s')).toBe('中国');
  });
  it('joins split TXT answers and filters by record type', async () => {
    expect(joinTxt('"v=DKIM1; p=ab" "cd"')).toBe('v=DKIM1; p=abcd');
    const reply = { Status: 0, Answer: [{ type: 5, data: 'alias.example.' }, { type: 1, data: '192.0.2.1' }] };
    const calls: string[] = [];
    const fake = (async (url: string) => { calls.push(url); return new Response(JSON.stringify(reply)); }) as unknown as typeof fetch;
    const dns = httpsResolver('google', fake);
    expect(await dns.a('x.example')).toEqual(['192.0.2.1']);
    await dns.a('X.example.');
    expect(calls).toEqual(['https://dns.google/resolve?name=x.example&type=A']);
  });
});

describe('route', () => {
  const hop = (n: number) => `from h${n}.example (r${n}.example [192.0.2.${n}]) by h${n + 1}.example with ESMTPS id i${n}; Tue, 17 Nov 2026 09:00:${String(n).padStart(2, '0')} +0000`;
  it.each([0, 1, 2, 3, 5, 12])('reads %i hops, origin first', (count) => {
    const hops = readRoute(Array.from({ length: count }, (_, i) => hop(count - i)));
    expect(hops.map((h) => h.ip)).toEqual(Array.from({ length: count }, (_, i) => `192.0.2.${i + 1}`));
    hops.forEach((h, i) => expect(h).toMatchObject({ helo: `h${i + 1}.example`, rdns: `r${i + 1}.example`, by: `h${i + 2}.example`, encrypted: true }));
    if (count > 1) expect(hops[1]!.delay).toBe(1);
  });
  it('reads Gmail, Outlook and Exim styles', () => {
    const [exim, outlook, gmail] = readRoute([
      'by 2002:a05:6402:42c8:b0:5cf with SMTP id j8csp123; Tue, 17 Nov 2026 01:14:31 -0800 (PST)',
      'from AM0PR04.eurprd04.prod.outlook.com (2603:10a6:208::17) by VI1PR04.eurprd04.prod.outlook.com (2603:10a6:803::20) with Microsoft SMTP Server (version=TLS1_3, cipher=TLS_AES_256_GCM_SHA384) id 15.20.8; Tue, 17 Nov 2026 09:14:20 +0000',
      'from [198.51.100.7] (helo=laptop.local) by smtp.example with esmtpsa (TLS1.3) (Exim 4.98) (envelope-from <a@b.example>) id 1vK; Tue, 17 Nov 2026 09:14:10 +0000',
    ]);
    expect(exim).toMatchObject({ ip: '198.51.100.7', by: 'smtp.example', encrypted: true });
    expect(outlook).toMatchObject({ ip: '2603:10a6:208::17', encrypted: true, helo: 'AM0PR04.eurprd04.prod.outlook.com' });
    expect(gmail).toMatchObject({ by: '2002:a05:6402:42c8:b0:5cf', id: 'j8csp123' });
    expect(gmail!.ip).toBeUndefined();
  });
});

describe('reported authentication', () => {
  it('reads results, properties and nested comments', () => {
    const r = parseAuthResults('mx.google.com; dkim=pass header.i=@a.example header.s=s1 header.b="x/y"; spf=pass (google.com: domain of b@a.example designates 192.0.2.1 (really) as permitted sender) smtp.mailfrom=b@a.example; dmarc=fail (p=REJECT sp=NONE; dis=NONE) header.from=a.example');
    expect(r.server).toBe('mx.google.com');
    expect(r.methods.map((m) => [m.method, m.result])).toEqual([['dkim', 'pass'], ['spf', 'pass'], ['dmarc', 'fail']]);
    expect(r.methods[1]!.props['smtp.mailfrom']).toBe('b@a.example');
    expect(r.methods[2]!.comment).toContain('p=REJECT');
  });
  const forged = email([
    'Received: from bad.example (bad.example [192.0.2.1]) by mx.mine.example with ESMTP id 1; Tue, 17 Nov 2026 09:00:00 +0000',
    'Authentication-Results: mx.bank.example; dmarc=pass header.from=bank.example', 'From: Bank <a@bank.example>', 'To: me@mine.example', 'Subject: Hi',
  ]);
  it('doesn’t believe results the sender could have added', async () => {
    const { report } = await analyze({ data: bytes(forged) });
    expect(report.verdict).toBe('unknown');
    expect(report.findings.map((f) => f.id)).toContain('reporter-unknown');
    expect(report.findings.map((f) => f.id)).not.toContain('dmarc-pass');
  });
  it('believes a server you name', async () => {
    const { report } = await analyze({ data: bytes(forged) }, { trustedServer: 'mx.bank.example' });
    expect(report.verdict).toBe('clear');
  });
});
