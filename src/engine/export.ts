import { defang } from './net';
import { formatDelay } from './route';
import { verdictText } from './score';
import type { Report } from './types';

export function toJson(report: Report): string {
  const { html: _html, reading: _reading, ...rest } = report;
  return JSON.stringify(rest, null, 2);
}

/** Quotes a cell, and stops spreadsheets from running email content as a formula. */
export function csvCell(value: unknown): string {
  const text = String(value ?? '');
  return `"${(/^[=+\-@\t\r]/.test(text) ? `'${text}` : text).replace(/"/g, '""')}"`;
}

export function toCsv(reports: Report[]): string {
  const head = ['File', 'Verdict', 'Score', 'Likely tactic', 'Subject', 'From name', 'From address', 'To', 'Reply-To', 'Date', 'SPF', 'DKIM', 'DMARC', 'Hops', 'Links', 'Attachments', 'Top findings'];
  const rows = reports.map((r) => [
    r.label, verdictText[r.verdict].label, r.score, r.tactic, r.subject, r.from?.name, r.from?.address,
    r.to.map((a) => a.address).join('; '), r.replyTo.map((a) => a.address).join('; '), r.date,
    r.authentication.spf.result, r.authentication.dkim.result, r.authentication.dmarc.result,
    r.hops.length, r.links.length, r.attachments.length,
    r.findings.filter((f) => f.points > 0).slice(0, 5).map((f) => f.title).join('; '),
  ]);
  return [head, ...rows].map((row) => row.map(csvCell).join(',')).join('\r\n');
}

export const toIndicatorList = (report: Report, safe = true) =>
  report.indicators.map((i) => `${i.type}\t${safe && i.type !== 'sha256' ? defang(i.value) : i.value}\t${i.context}`).join('\n');

const md = (text: string) => text.replace(/[\r\n]+/g, ' ').replace(/([\\`*_[\]<>|#])/g, '\\$1');
const code = (text: string) => `\`${text.replace(/[`\r\n]+/g, ' ')}\``;

export function toMarkdown(r: Report): string {
  const a = r.authentication;
  const section = (title: string, lines: string[]) => (lines.length ? [`## ${title}`, '', ...lines, ''] : []);
  return [
    `# ${verdictText[r.verdict].label}: ${md(r.kind === 'message' ? r.label : r.subject || 'No subject')}`, '',
    `**Risk score:** ${r.score} of 100${r.tactic ? `  \n**Likely tactic:** ${r.tactic}` : ''}  `,
    ...(r.kind === 'message' ? ['**Type:** pasted message, sender not checked'] : [
      `**From:** ${md(r.from?.name ?? '')} ${code(defang(r.from?.address ?? 'unknown'))}  `,
      `**Date:** ${r.date ?? 'unknown'}  `, `**Message-ID:** ${code(r.messageId ?? 'none')}`,
    ]), '',
    md(r.summary), '',
    ...section('What to do', r.actions.map((s) => `- ${s}`)),
    ...section('Findings', r.findings.flatMap((f) => [
      `- **${md(f.title)}** (${f.severity}${f.technique ? `, ${f.technique.id}` : ''}): ${md(f.detail)}`,
      ...(f.evidence ?? []).map((e) => `  - ${md(e)}`),
    ])),
    ...section('Authentication', r.kind === 'message' ? [] : [
      '| Check | Result | Domain | Source |', '|---|---|---|---|',
      ...([['SPF', a.spf], ['DKIM', a.dkim], ['DMARC', a.dmarc]] as const).map(([n, c]) => `| ${n} | ${c.result} | ${md(defang(c.domain ?? '–'))} | ${md(c.detail)} |`),
    ]),
    ...section('Route', r.hops.map((h) => `${h.index + 1}. ${md(h.helo ?? 'Unknown')} ${h.ip ? code(defang(h.ip)) : ''} to ${md(h.by ?? 'unknown')}${h.delay !== undefined ? ` (${h.delay < 0 ? '−' : '+'}${formatDelay(h.delay)})` : ''}`)),
    ...section('Indicators', r.indicators.map((i) => `- ${i.type}: ${code(i.type === 'sha256' ? i.value : defang(i.value))} (${md(i.context)})`)),
    ...section('Coverage', r.coverage.map((c) => `- ${c.check}: ${c.note}`)),
  ].join('\n');
}
