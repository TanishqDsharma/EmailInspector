import PostalMime, { addressParser, decodeWords } from 'postal-mime';
import { attachmentFindings, readAttachments, type RawAttachment } from './attachments';
import { authFindings, checkAuthentication, isVouched } from './auth';
import { brandOwned, freeMail } from './brands';
import { contentFindings } from './content';
import { httpsResolver } from './dns';
import { readHtml } from './html';
import { claimedBrand, identityFindings, isOfficialSender } from './identity';
import { collectLinks, linkFindings } from './links';
import { readPlainMessage } from './message';
import { orgDomain, parseIp } from './net';
import { readMessage } from './reading';
import { entryHop, readRoute, routeFindings } from './route';
import { headlineFor, nameTactic, nextSteps, score, sortFindings, topReasons } from './score';
import { fromBinary, headerValue, headerValues, readSource } from './source';
import { defaultOptions, type Address, type AnalysisOptions, type Coverage, type Environment, type Indicator, type Kind, type Report } from './types';

export interface Input {
  /** Raw message bytes from a file, or pasted text. */
  data: Uint8Array | string;
  label?: string;
  /** Use "message" for bare text without email headers. */
  kind?: Kind;
}

export interface Result {
  report: Report;
  /** Emails attached to this one, ready to be analyzed themselves. */
  attachedMessages: { label: string; data: Uint8Array }[];
}

function addresses(values: string[]): Address[] {
  return values.flatMap((v) => addressParser(v, { flatten: true })).flatMap((a) => {
    const address = (a.address ?? '').trim().toLowerCase();
    const domain = address.split('@')[1] ?? '';
    const name = decodeWords(a.name ?? '').replace(/\s+/g, ' ').trim();
    return address || name ? [{ name, address, domain, org: domain ? orgDomain(domain) : '' }] : [];
  });
}

const cleanDomains = (list: string[]) =>
  [...new Set(list.map((d) => orgDomain(d.trim().toLowerCase().replace(/^@|^https?:\/\/|\/.*$/g, ''))).filter(Boolean))];

export async function analyze(input: Input, chosen: Partial<AnalysisOptions> = {}, env: Environment = {}): Promise<Result> {
  const options = { ...defaultOptions, ...chosen };
  const own = cleanDomains(options.ownDomains);
  if (input.kind === 'message') {
    const text = typeof input.data === 'string' ? input.data : new TextDecoder().decode(input.data);
    const report = await readPlainMessage(text, input.label ?? '', options, own);
    report.indicators = indicators(report);
    return { report, attachedMessages: [] };
  }
  const exact = typeof input.data !== 'string';
  const source = readSource(input.data);
  const { headers } = source;
  const mail = await PostalMime.parse(source.bytes, { attachmentEncoding: 'arraybuffer', forceRfc822Attachments: true, maxNestingDepth: 100 });
  const dns = options.liveDns ? env.resolver ?? httpsResolver(options.dnsProvider) : undefined;

  const fromHeaders = headerValues(headers, 'From');
  const from = addresses(fromHeaders.slice(0, 1))[0];
  const to = addresses([...headerValues(headers, 'To'), ...headerValues(headers, 'Cc')]);
  const replyTo = addresses(headerValues(headers, 'Reply-To'));
  const returnPath = (headerValue(headers, 'Return-Path') ?? '').replace(/[<>\s]/g, '').toLowerCase();
  const subject = decodeWords(headerValue(headers, 'Subject') ?? '').trim();
  const dateHeader = headerValue(headers, 'Date');
  const date = dateHeader && !Number.isNaN(Date.parse(dateHeader)) ? new Date(dateHeader).toISOString() : undefined;

  const hops = readRoute(headerValues(headers, 'Received'));
  const authentication = await checkAuthentication(source, hops, from?.domain ?? '', returnPath, options, dns);
  const vouched = isVouched(authentication);

  const raw: RawAttachment[] = mail.attachments.map((a, i) => ({
    name: a.filename || (a.mimeType === 'message/rfc822' ? `Attached email ${i + 1}.eml` : `Unnamed part ${i + 1}`),
    type: a.mimeType, inline: a.disposition === 'inline' || !!a.related,
    bytes: typeof a.content === 'string' ? fromBinary(a.content) : new Uint8Array(a.content),
  }));
  const files = await readAttachments(raw, env);
  const html = mail.html ? readHtml(mail.html) : null;
  const visible = (html?.text || mail.text || '').trim();
  const recipients = [...new Set([...to.map((a) => a.address), ...addresses(headerValues(headers, 'Delivered-To')).map((a) => a.address)])];
  const recipientDomains = [...new Set(recipients.map((r) => orgDomain(r.split('@')[1] ?? '')).filter(Boolean))];
  const links = collectLinks(html, mail.text ?? '', files.urls, recipients, own, vouched ? from?.org ?? '' : '');

  const softLinks = new Set(['link-recipient-in-url', 'link-open-redirect', 'link-shortener', 'link-download']);
  const official = vouched && isOfficialSender(from, own);
  const findings = sortFindings([
    ...authFindings(authentication, from?.domain ?? '', exact),
    ...identityFindings({ from, fromCount: fromHeaders.length, replyTo, returnPath, auth: authentication, options, own, recipientDomains }),
    ...routeFindings(hops, date),
    ...linkFindings(links, claimedBrand(from)?.name ?? null),
    ...attachmentFindings(files.attachments, visible),
    ...contentFindings(subject, visible, html),
  ].map((f) => {
    // Newsletters track clicks and banks do write about sign-ins, so a proven sender softens those signs.
    const expected = (vouched && softLinks.has(f.id)) || (official && f.category === 'content' && f.severity === 'warning');
    return expected ? { ...f, severity: 'info' as const, points: Math.round(f.points * 0.25) } : f;
  }));

  const { spf, dkim, dmarc } = authentication;
  const believable = authentication.reporterTrusted || [spf, dkim, dmarc].some((c) => c.source === 'verified' && c.result !== 'temperror');
  const evidence = !!from?.address && believable && [spf, dkim, dmarc].some((c) => c.result !== 'unknown' && c.source !== 'none');
  const result = score(findings, options.sensitivity, evidence);
  const tactic = nameTactic(findings, result.verdict);
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', fromBinary(source.headers.map((h) => h.raw).join('\n') + source.body)));

  const report: Report = {
    id: [...digest.subarray(0, 8)].map((b) => b.toString(16).padStart(2, '0')).join(''),
    kind: 'email',
    label: input.label || subject || 'Untitled email',
    analyzedAt: new Date().toISOString(),
    ...result, tactic,
    headline: headlineFor(result.verdict),
    summary: summarize(findings, result.verdict, from?.domain, vouched),
    actions: nextSteps(result.verdict, tactic, options.liveDns),
    findings, subject, date, from, to, replyTo,
    returnPath: returnPath || undefined,
    messageId: headerValue(headers, 'Message-ID'),
    authentication, hops, links,
    remoteImages: [...new Set(html?.remoteImages ?? [])],
    attachments: files.attachments,
    text: visible, html: mail.html, reading: readMessage(html, visible, links), headers,
    coverage: coverage(source.hasBody, authentication, options, !!env.decodeImage),
    indicators: [], options,
  };
  report.indicators = indicators(report);
  return {
    report,
    attachedMessages: raw.filter((a) => a.type === 'message/rfc822' || /\.eml$/i.test(a.name)).map((a) => ({ label: a.name, data: a.bytes })),
  };
}

function summarize(findings: Report['findings'], verdict: Report['verdict'], domain: string | undefined, vouched: boolean): string {
  if (verdict === 'unknown') return 'Nothing obviously wrong turned up, but no trustworthy result shows who sent this.';
  if (verdict === 'clear') {
    return vouched ? `It really was sent on behalf of ${domain}, and no check found a serious problem.` : 'No check found a serious problem, though the sender isn’t fully proven.';
  }
  return topReasons(findings);
}

function coverage(hasBody: boolean, auth: Report['authentication'], options: AnalysisOptions, canReadImages: boolean): Coverage[] {
  const provider = options.dnsProvider === 'google' ? 'Google' : 'Cloudflare';
  const sources = new Set([auth.spf, auth.dkim, auth.dmarc].map((c) => c.source));
  return [
    {
      check: 'Sender authentication',
      status: sources.has('verified') || sources.has('reported') ? 'done' : 'missing',
      note: sources.has('verified') ? 'Checked against today’s DNS records' : sources.has('reported') ? 'Read from results your mail server recorded' : 'The message carries no results',
    },
    {
      check: 'Live DNS', status: options.liveDns ? 'done' : 'skipped',
      note: options.liveDns ? `Domain names were looked up through ${provider}. The message itself wasn’t sent.` : 'Off, so nothing left this device',
    },
    { check: 'Links and wording', status: hasBody ? 'done' : 'missing', note: hasBody ? 'Read without opening any link' : 'Headers only, there’s no message body' },
    { check: 'Attachments', status: hasBody ? 'done' : 'missing', note: hasBody ? 'Inspected without running anything' : 'Headers only' },
    { check: 'QR codes', status: !hasBody ? 'missing' : canReadImages ? 'done' : 'skipped', note: !hasBody ? 'Headers only' : canReadImages ? 'Looked for in attached images' : 'Image reading isn’t available here' },
    { check: 'Link and file reputation', status: 'skipped', note: 'Not looked up. Search the indicators in your own threat intelligence tools.' },
  ];
}

function indicators(r: Report): Indicator[] {
  const out = new Map<string, Indicator>();
  const add = (type: Indicator['type'], value: string | undefined, context: string) => {
    if (value && !out.has(`${type} ${value}`)) out.set(`${type} ${value}`, { type, value, context });
  };
  add('email', r.from?.address, 'Sender');
  for (const a of r.replyTo) add('email', a.address, 'Reply-To');
  add('email', r.returnPath?.includes('@') ? r.returnPath : undefined, 'Return-Path');
  if (r.from && !freeMail.has(r.from.org)) add('domain', r.from.domain, 'Sender');
  add('ip', entryHop(r.hops)?.ip, 'Sending server');
  for (const l of r.links.slice(0, 200)) {
    if (!/^https?:/i.test(l.target)) continue;
    add('url', l.target, l.origin === 'qr' ? 'QR code' : 'Link');
    if (parseIp(l.host)) add('ip', l.host, 'Link');
    else if (!brandOwned(l.org)) add('domain', l.host, 'Link');
  }
  for (const a of r.attachments) if (!a.inline || a.severity !== 'info') add('sha256', a.sha256, a.name);
  return [...out.values()];
}
