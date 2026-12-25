import { parseTags, readSignatures } from './dkim';
import { orgDomain } from './net';
import { entryHop } from './route';
import { headerValue, headerValues, type Source } from './source';
import { checkSpf } from './spf';
import type { AnalysisOptions, AuthCheck, Authentication, AuthResult, Finding, Hop, Resolver } from './types';

interface Reported { server: string; methods: { method: string; result: AuthResult; props: Record<string, string>; comment: string }[] }

const results = new Set(['pass', 'fail', 'softfail', 'neutral', 'none', 'policy', 'temperror', 'permerror']);

export function parseAuthResults(value: string): Reported {
  const comments: string[] = [];
  const flat = value.replace(/\(([^()]*(?:\([^()]*\)[^()]*)*)\)/g, (_, c: string) => ` \u0001${comments.push(c) - 1} `);
  const parts = flat.split(';').map((p) => p.trim()).filter(Boolean);
  let server = '';
  const methods: Reported['methods'] = [];
  for (const part of parts) {
    const m = /^([a-z][a-z0-9-]*)(?:\/\d+)?\s*=\s*([a-z]+)/i.exec(part);
    if (!m) {
      if (!server && !methods.length && !/^i=\d+$/.test(part)) server = part.split(/\s/)[0]!.toLowerCase();
      continue;
    }
    if (/^i$/i.test(m[1]!)) continue;
    const raw = m[2]!.toLowerCase();
    const props: Record<string, string> = {};
    for (const p of part.matchAll(/\b((?:smtp|header|policy|body)\.[a-z0-9_-]+)\s*=\s*("[^"]*"|[^\s;]+)/gi)) {
      props[p[1]!.toLowerCase()] ??= p[2]!.replace(/^"|"$/g, '');
    }
    methods.push({
      method: m[1]!.toLowerCase(), props,
      result: raw === 'hardfail' ? 'fail' : results.has(raw) ? raw as AuthResult : 'unknown',
      comment: [...part.matchAll(/\u0001(\d+)/g)].map((c) => comments[Number(c[1])]).join(' '),
    });
  }
  return { server, methods };
}

/** DMARC passed, and the result comes from a source worth believing. */
export const isVouched = (auth: Authentication) =>
  auth.dmarc.result === 'pass' && (auth.dmarc.source === 'verified' || auth.reporterTrusted);

const missing = (detail: string): AuthCheck => ({ result: 'unknown', aligned: null, source: 'none', detail });
const domainOf = (value = '') => value.replace(/[<>]/g, '').split('@').pop()!.toLowerCase();

export async function checkAuthentication(
  source: Source, hops: Hop[], fromDomain: string, returnPath: string, options: AnalysisOptions, dns?: Resolver,
): Promise<Authentication> {
  const { headers } = source;
  const fromOrg = orgDomain(fromDomain);
  const aligned = (domain?: string) => (domain && fromOrg ? orgDomain(domain) === fromOrg : null);

  const reports = headerValues(headers, 'Authentication-Results').map(parseAuthResults);
  const wanted = options.trustedServer.trim().toLowerCase();
  const receivers = new Set(hops.slice(-4).map((h) => orgDomain(h.by ?? '')).filter(Boolean));
  const report = wanted ? reports.find((r) => r.server === wanted) : reports[0];
  // Microsoft 365 leaves its own name out of the header.
  if (report && !report.server && receivers.has('outlook.com')) report.server = 'outlook.com';
  const reporterTrusted = !!report && (!!wanted || (!!report.server && receivers.has(orgDomain(report.server))));
  const find = (method: string) => report?.methods.filter((m) => m.method === method) ?? [];
  const by = report?.server ? `Reported by ${report.server}` : 'Reported in the headers';

  let spf = missing('No SPF result in the headers');
  const spfReport = find('spf')[0];
  const receivedSpf = headerValue(headers, 'Received-SPF');
  if (spfReport) {
    const domain = domainOf(spfReport.props['smtp.mailfrom'] ?? spfReport.props['smtp.helo'] ?? returnPath);
    spf = { result: spfReport.result, domain, aligned: aligned(domain), source: 'reported', detail: by };
  } else if (receivedSpf) {
    const word = receivedSpf.trim().split(/[\s(]/)[0]!.toLowerCase();
    const domain = domainOf(/envelope-from=("?)([^";\s]+)\1/i.exec(receivedSpf)?.[2] ?? returnPath);
    spf = { result: results.has(word) ? word as AuthResult : 'unknown', domain, aligned: aligned(domain), source: 'reported', detail: 'Reported in the Received-SPF header' };
  }

  const signatures = await readSignatures(source, dns);
  let dkim = missing(signatures.length ? 'Signed, but no server recorded a result' : 'No DKIM signature');
  if (!signatures.length) dkim.result = 'none';
  const dkimReports = find('dkim').map((m) => ({ ...m, domain: domainOf(m.props['header.d'] ?? m.props['header.i'] ?? '') }));
  const bestDkim = dkimReports.find((m) => m.result === 'pass' && aligned(m.domain)) ?? dkimReports.find((m) => m.result === 'pass') ?? dkimReports[0];
  if (bestDkim) dkim = { result: bestDkim.result, domain: bestDkim.domain || undefined, aligned: aligned(bestDkim.domain), source: 'reported', detail: by };

  let dmarc: Authentication['dmarc'] = missing('No DMARC result in the headers');
  const dmarcReport = find('dmarc')[0];
  if (dmarcReport) {
    const policy = /\bp=(\w+)/i.exec(dmarcReport.comment)?.[1]?.toLowerCase();
    dmarc = {
      result: dmarcReport.result, domain: domainOf(dmarcReport.props['header.from'] ?? fromDomain),
      aligned: dmarcReport.result === 'pass', source: 'reported', detail: by, policy,
    };
  }

  if (dns) {
    const entry = entryHop(hops);
    const ip = /client-ip=([0-9a-f:.]+)/i.exec(receivedSpf ?? '')?.[1]
      ?? /(?:sender IP is|designates) ([0-9a-f:.]+)/i.exec(spfReport?.comment ?? '')?.[1] ?? entry?.ip;
    if (ip) {
      const live = await checkSpf(ip, returnPath || fromDomain, entry?.helo ?? '', dns);
      spf = { result: live.result, domain: live.domain, aligned: aligned(live.domain), source: 'verified', detail: live.detail };
    }
    const good = signatures.filter((s) => s.signature === 'valid' && s.bodyHash === 'match');
    const best = good.find((s) => aligned(s.domain)) ?? good[0];
    const checked = signatures.filter((s) => ['valid', 'invalid', 'no-key'].includes(s.signature));
    if (best) dkim = { result: 'pass', domain: best.domain, aligned: aligned(best.domain), source: 'verified', detail: `The signature from ${best.domain} is genuine and the body is unchanged` };
    else if (checked.some((s) => s.signature === 'invalid' || s.bodyHash === 'mismatch')) {
      const bad = checked.find((s) => s.signature === 'invalid' || s.bodyHash === 'mismatch')!;
      dkim = {
        result: 'fail', domain: bad.domain, aligned: aligned(bad.domain), source: 'verified',
        detail: bad.bodyHash === 'mismatch' ? 'The body no longer matches the signature' : 'The signature doesn’t match the headers',
      };
    }
    if (fromDomain) dmarc = await liveDmarc(fromDomain, spf, dkim, dns);
  }
  return { spf, dkim, dmarc, signatures, reporter: report?.server || undefined, reporterTrusted };
}

async function liveDmarc(fromDomain: string, spf: AuthCheck, dkim: AuthCheck, dns: Resolver): Promise<Authentication['dmarc']> {
  const org = orgDomain(fromDomain);
  try {
    let where = fromDomain;
    const read = async (domain: string) =>
      (await dns.txt(`_dmarc.${domain}`)).find((r) => /^v=DMARC1\s*(?:;|$)/i.test(r.trim()));
    let record = await read(fromDomain);
    if (!record && org !== fromDomain) { where = org; record = await read(org); }
    if (!record) return { result: 'none', domain: fromDomain, aligned: null, source: 'verified', detail: `${org} doesn’t publish a DMARC policy` };
    const tags = parseTags(record);
    const matches = (check: AuthCheck, mode?: string) => check.result === 'pass' && !!check.domain
      && (mode?.toLowerCase() === 's' ? check.domain === fromDomain : orgDomain(check.domain) === org);
    const pass = matches(spf, tags.aspf) || matches(dkim, tags.adkim);
    const policy = ((where !== fromDomain && tags.sp) || tags.p || 'none').toLowerCase();
    const unsure = !pass && [spf, dkim].some((c) => c.result === 'temperror' || c.result === 'unknown');
    return {
      result: pass ? 'pass' : unsure ? 'unknown' : 'fail', domain: fromDomain, aligned: pass, source: 'verified', policy,
      detail: pass ? `Meets the policy published by ${where}`
        : unsure ? 'SPF or DKIM could not be settled, so DMARC can’t be either'
          : `Neither SPF nor DKIM vouches for ${fromDomain}`,
    };
  } catch (error) {
    return { result: 'temperror', domain: fromDomain, aligned: null, source: 'verified', detail: error instanceof Error ? error.message : 'DNS lookup failed' };
  }
}

export function authFindings(auth: Authentication, fromDomain: string, exactSource: boolean): Finding[] {
  const out: Finding[] = [];
  const { spf, dkim, dmarc } = auth;
  const spoof = { id: 'T1672', name: 'Email Spoofing' };
  if (dmarc.result === 'fail') {
    out.push({
      id: 'dmarc-fail', category: 'authentication', severity: 'serious', points: 30, technique: spoof,
      title: `Not proven to come from ${fromDomain}`,
      detail: 'DMARC failed: no passing check matches the sender address you see. Forged senders fail this way, and so do some mailing lists and forwarders.',
      evidence: [dmarc.detail, ...(dmarc.policy ? [`Published policy: ${dmarc.policy}`] : [])],
    });
  } else if (dmarc.result !== 'pass') {
    if (spf.result === 'fail' || spf.result === 'softfail') {
      out.push({
        id: 'spf-fail', category: 'authentication', severity: spf.result === 'fail' ? 'serious' : 'warning',
        points: spf.result === 'fail' ? 20 : 10, technique: spoof,
        title: 'The sending server isn’t authorised',
        detail: `The SPF record for ${spf.domain || 'the sender’s domain'} doesn’t approve the server that sent this.`,
        evidence: [spf.detail],
      });
    }
    if (dkim.result === 'fail') {
      out.push({
        id: 'dkim-fail', category: 'authentication', severity: 'warning', points: 12,
        title: 'The DKIM signature doesn’t verify',
        detail: 'The message was changed after signing, or the signature isn’t genuine.', evidence: [dkim.detail],
      });
    }
    const passes = [spf, dkim].filter((c) => c.result === 'pass');
    if (passes.length && passes.every((c) => c.aligned === false)) {
      out.push({
        id: 'unaligned', category: 'authentication', severity: 'warning', points: 10,
        title: 'The checks passed for a different domain',
        detail: `SPF or DKIM passed, but for ${passes.map((c) => c.domain).join(' and ')}, not ${fromDomain}. That proves who relayed the message, not who the sender claims to be.`,
      });
    }
    if (dmarc.result === 'none' && !passes.length) {
      out.push({
        id: 'no-auth', category: 'authentication', severity: 'warning', points: 8,
        title: 'Nothing vouches for the sender',
        detail: `${fromDomain || 'The sender’s domain'} has no DMARC policy, and neither SPF nor DKIM passed.`,
      });
    }
  }
  if (isVouched(auth)) {
    out.push({
      id: 'dmarc-pass', category: 'authentication', severity: 'good', points: 0,
      title: `Really sent on behalf of ${fromDomain}`,
      detail: 'DMARC passed. This proves the domain, not good intent: criminals can register domains and hijack real accounts.',
      evidence: [dmarc.detail],
    });
  }
  if (auth.reporter && !auth.reporterTrusted && dmarc.source === 'reported') {
    out.push({
      id: 'reporter-unknown', category: 'authentication', severity: 'info', points: 0,
      title: 'These results may not be from your mail server',
      detail: `They’re signed “${auth.reporter}”, which doesn’t match a server near the end of the route. A sender can add fake results. Set your mail server’s name in options, or turn on live DNS checks.`,
    });
  }
  for (const s of auth.signatures) {
    if (s.bodyHash === 'mismatch' && dkim.source !== 'verified') {
      out.push({
        id: `body-hash-${s.domain}`, category: 'authentication',
        severity: exactSource ? 'warning' : 'info', points: exactSource ? 8 : 0,
        title: exactSource ? 'The body changed after it was signed' : 'The pasted body doesn’t match its signature',
        detail: exactSource
          ? `The body doesn’t match the fingerprint signed by ${s.domain}. Mailing lists that add footers do this, and so does tampering.`
          : 'Copying and pasting often changes spacing, so this proves nothing. Open the original .eml file for a reliable check.',
      });
    }
    if (s.partialBody) {
      out.push({
        id: `partial-${s.domain}`, category: 'authentication', severity: 'warning', points: 8,
        title: 'Only part of the body is signed',
        detail: `The signature from ${s.domain} uses a length limit, so anyone could have added content after the signed part.`,
      });
    }
    if (s.signedHeaders.length && !s.signedHeaders.includes('from')) {
      out.push({
        id: `from-unsigned-${s.domain}`, category: 'authentication', severity: 'warning', points: 10,
        title: 'The sender address isn’t covered by the signature',
        detail: `The signature from ${s.domain} leaves out the From header, which the DKIM standard requires.`,
      });
    }
  }
  return out;
}
