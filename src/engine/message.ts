import { brandOwned } from './brands';
import { contentFindings } from './content';
import { collectLinks, linkFindings } from './links';
import { defang } from './net';
import { readMessage } from './reading';
import { headlineFor, nameTactic, nextSteps, score, sortFindings, topReasons } from './score';
import type { AnalysisOptions, AuthCheck, Coverage, Finding, LinkInfo, Report } from './types';

const strong = /^(?:received|return-path|delivered-to|dkim-signature|arc-seal|authentication-results|message-id|mime-version):/i;
const usual = /^(?:from|to|cc|subject|date|reply-to|content-type|x-[\w-]+):/i;

/** Tells a full email, or its headers, from text copied out of a chat or a mail window. */
export function looksLikeEmail(text: string): boolean {
  const lines = text.slice(0, 40_000).trimStart().split(/\r\n|\r|\n/);
  if (/^(?:Original Message|Download Original)\b/i.test(lines[0]!)) return lines.some((l) => strong.test(l));
  const end = lines.findIndex((l) => !l.trim());
  const head = lines.slice(0, end < 0 ? undefined : end);
  if (head.some((l) => strong.test(l))) return true;
  const known = head.filter((l) => usual.test(l));
  return known.length > 1 || known.some((l) => /^from:.*@/i.test(l));
}

const unproven = (): AuthCheck => ({ result: 'unknown', aligned: null, source: 'none', detail: 'Pasted text carries no proof of who sent it' });

/** Links outside the known companies' own sites. Regions in the drawing use the same test. */
export const unfamiliar = (link: LinkInfo) => !!link.host && !brandOwned(link.org);

/** A demand and a link are each ordinary. Together in a text, they're how most text scams work. */
function demandWithLink(links: LinkInfo[], wording: Finding[], own: string[]): Finding[] {
  const targets = links.filter((l) => unfamiliar(l) && !own.includes(l.org));
  const demands = ['content-credentials', 'content-pressure', 'content-payment', 'content-delivery', 'content-prize', 'content-job'];
  if (!targets.length || !wording.some((f) => demands.includes(f.id))) return [];
  return [{
    id: 'link-demand', category: 'links', severity: 'warning', points: 10, title: 'Wants you to act through its link',
    detail: 'Go to the company’s own site or app instead, by typing the address yourself.', evidence: targets.slice(0, 4).map((l) => defang(l.target.slice(0, 160))),
  }];
}

/** Judges bare text, such as an SMS or a chat, by the only evidence it has: its wording and links. */
export async function readPlainMessage(input: string, label: string, options: AnalysisOptions, own: string[]): Promise<Report> {
  const text = input.replace(/\r\n|\r/g, '\n').trim();
  if (!text) throw new Error('There’s no text to check.');
  const links = collectLinks(null, text, [], [], own, '', true);
  const wording = contentFindings('', text, null);
  const findings = sortFindings([...linkFindings(links, null), ...demandWithLink(links, wording, own), ...wording]);
  // Words can raise suspicion but never clear a sender, so this can't end in "clear".
  const result = score(findings, options.sensitivity, false, 'message');
  const tactic = nameTactic(findings, result.verdict);
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text)));
  const start = text.replace(/\s+/g, ' ');
  const missing = (check: string, note: string): Coverage => ({ check, status: 'missing', note });
  return {
    id: [...digest.subarray(0, 8)].map((b) => b.toString(16).padStart(2, '0')).join(''),
    kind: 'message',
    label: label || (start.length > 48 ? `${start.slice(0, 48).replace(/\s\S*$/, '')}…` : start),
    analyzedAt: new Date().toISOString(),
    ...result, tactic,
    headline: headlineFor(result.verdict, 'message'),
    summary: result.verdict === 'unknown'
      ? findings.some((f) => f.points) ? `${topReasons(findings)} That alone doesn’t make it a scam, and pasted text can’t prove who sent it.`
        : 'The wording and links show no clear warning signs, but pasted text can’t prove who sent it.'
      : topReasons(findings),
    actions: nextSteps(result.verdict, tactic, options.liveDns, 'message'),
    findings, subject: '', to: [], replyTo: [],
    authentication: { spf: unproven(), dkim: unproven(), dmarc: unproven(), signatures: [], reporterTrusted: false },
    hops: [], links, remoteImages: [], attachments: [], text, reading: readMessage(null, text, links, true), headers: [],
    coverage: [
      { check: 'Links and wording', status: 'done', note: 'Read without opening any link' },
      missing('Sender', 'Pasted text carries no proof of who sent it. For an email, use the original file.'),
      missing('Attachments and QR codes', 'Only text was pasted'),
      { check: 'Link reputation', status: 'skipped', note: 'Not looked up. Search the indicators in your own threat intelligence tools.' },
    ],
    indicators: [], options,
  };
}
