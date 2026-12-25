import { readdirSync, readFileSync, statSync } from 'node:fs';
import { basename, join } from 'node:path';
import { parseArgs, styleText } from 'node:util';
import {
  analyze, defang, formatDelay, toCsv, toIndicatorList, toJson, toMarkdown, verdictText,
  type AnalysisOptions, type Report, type Severity, type Verdict,
} from '../engine';
import { decodeImage } from './decode';

const help = `Email Inspector: find out whether an email is genuine, and why.

Usage
  email-inspector <file.eml | folder | -> [more files] [options]

Output
  --json              Full report as JSON
  --md                Report as Markdown
  --csv               One line per email
  --iocs              Indicators only, made safe to share

Analysis
  --sensitivity <s>   relaxed, balanced (default) or strict
  --live-dns          Check SPF, DKIM and DMARC against DNS now
  --dns <provider>    cloudflare (default) or google
  --own-domain <d>    A domain you own. Repeat for more.
  --protect <name>    A person likely to be impersonated. Repeat for more.
  --message           Treat the input as bare text, such as an SMS or chat
  --trusted-server <s>  The name your mail server uses in Authentication-Results

Automation
  --fail-on <level>   Exit with code 1 at this level or worse: suspicious or dangerous

Without --live-dns, nothing leaves this computer.
Exit codes: 0 finished, 1 matched --fail-on, 2 something went wrong.`;

/** Email text is hostile input: escape codes could rewrite what the terminal shows. */
export const plain = (text: string) =>
  text.replace(/[\u0000-\u0009\u000b-\u001f\u007f-\u009f\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff]/g, '�');
const line = (text: string) => plain(text.replace(/\s+/g, ' '));

type Style = Parameters<typeof styleText>[0];
const paint = (style: Style, text: string) => styleText(style, text, { stream: process.stdout });
const tone: Record<Verdict, Style> = { dangerous: ['bold', 'red'], suspicious: ['bold', 'yellow'], clear: ['bold', 'green'], unknown: ['bold', 'cyan'] };
const mark: Record<Severity, string> = {
  critical: paint('red', '✖'), serious: paint('red', '▲'), warning: paint('yellow', '●'), info: paint('gray', '·'), good: paint('green', '✔'),
};

function render(r: Report): string {
  const heading = (text: string) => `\n${paint('bold', text)}`;
  const a = r.authentication;
  const out = [
    `${paint(tone[r.verdict], verdictText[r.verdict].label)}${r.tactic ? ` (${r.tactic.toLowerCase()})` : ''}   risk ${r.score} of 100`,
    line(r.kind === 'message' ? r.label : r.subject || 'No subject'),
    r.kind === 'message' ? paint('gray', 'Bare text, so the sender can’t be checked') : paint('gray', `From ${line(r.from?.name ?? '')} <${line(r.from?.address ?? 'unknown')}>   ${r.date ?? ''}`),
    heading('What to do'), ...r.actions.map((s) => `  ${s}`),
    heading('Why'),
    ...r.findings.flatMap((f) => [
      `  ${mark[f.severity]} ${line(f.title)}`,
      paint('gray', `      ${line(f.detail)}`),
      ...(f.evidence ?? []).flatMap((e) => e.split('\n').map((part) => `      ${line(part)}`)),
    ]),
    ...(r.kind === 'message' ? [] : [heading('Sender checks'),
      ...([['SPF', a.spf], ['DKIM', a.dkim], ['DMARC', a.dmarc]] as const).map(([name, c]) => `  ${name.padEnd(6)}${c.result.padEnd(10)}${line(c.detail)}`)]),
  ];
  if (r.hops.length) {
    out.push(heading('Route'), ...r.hops.map((h) =>
      `  ${String(h.index + 1).padStart(2)}  ${line(h.helo ?? 'unknown')}${h.ip ? ` [${h.ip}]` : ''} to ${line(h.by ?? 'unknown')}${h.delay ? paint('gray', `  ${h.delay < 0 ? '−' : '+'}${formatDelay(h.delay)}`) : ''}`));
  }
  if (r.links.length) {
    out.push(heading(`Links (${r.links.length})`), ...r.links.slice(0, 15).map((l) => `  ${l.notes.length && l.flags.length ? mark.warning : ' '} ${line(defang(l.target)).slice(0, 140)}`));
    if (r.links.length > 15) out.push(`    and ${r.links.length - 15} more, in --json`);
  }
  if (r.attachments.length) {
    out.push(heading('Attachments'), ...r.attachments.flatMap((f) => [`  ${mark[f.severity]} ${line(f.name)}  ${f.detectedType}, ${f.size.toLocaleString('en')} bytes`, ...f.notes.map((n) => `      ${line(n)}`)]));
  }
  const gaps = r.coverage.filter((c) => c.status !== 'done');
  if (gaps.length) out.push(heading('Not checked'), ...gaps.map((c) => `  ${c.check}: ${c.note}`));
  return out.join('\n');
}

function expand(path: string): string[] {
  if (path === '-' || !statSync(path).isDirectory()) return [path];
  return readdirSync(path, { recursive: true, encoding: 'utf8' }).filter((f) => /\.eml$/i.test(f)).sort().map((f) => join(path, f));
}

function oneOf<T extends string>(name: string, value: string | undefined, allowed: readonly T[]): T | undefined {
  if (value === undefined || allowed.includes(value as T)) return value as T | undefined;
  throw new Error(`--${name} must be one of: ${allowed.join(', ')}`);
}

async function main(): Promise<number> {
  const { values: v, positionals } = parseArgs({
    allowPositionals: true,
    options: {
      help: { type: 'boolean', short: 'h' }, json: { type: 'boolean' }, md: { type: 'boolean' }, csv: { type: 'boolean' }, iocs: { type: 'boolean' },
      sensitivity: { type: 'string' }, 'live-dns': { type: 'boolean' }, dns: { type: 'string' }, 'own-domain': { type: 'string', multiple: true },
      protect: { type: 'string', multiple: true }, 'trusted-server': { type: 'string' }, message: { type: 'boolean' }, 'fail-on': { type: 'string' },
    },
  });
  const paths = positionals[0] === 'analyze' ? positionals.slice(1) : positionals;
  if (v.help || !paths.length) {
    console.log(help);
    return v.help ? 0 : 2;
  }
  const options: Partial<AnalysisOptions> = {
    sensitivity: oneOf('sensitivity', v.sensitivity, ['relaxed', 'balanced', 'strict']) ?? 'balanced',
    dnsProvider: oneOf('dns', v.dns, ['cloudflare', 'google']) ?? 'cloudflare',
    liveDns: !!v['live-dns'], ownDomains: v['own-domain'] ?? [], protectedNames: v.protect ?? [], trustedServer: v['trusted-server'] ?? '',
  };
  const failOn = oneOf('fail-on', v['fail-on'], ['suspicious', 'dangerous']);

  const reports: Report[] = [];
  let failed = false;
  const files = paths.flatMap(expand);
  if (!files.length) throw new Error('No .eml files found there.');
  for (const file of files) {
    try {
      const data = new Uint8Array(readFileSync(file === '-' ? 0 : file));
      reports.push((await analyze({ data, label: file === '-' ? 'Standard input' : basename(file), kind: v.message ? 'message' : 'email' }, options, { decodeImage })).report);
    } catch (error) {
      failed = true;
      console.error(`${file}: ${error instanceof Error ? error.message : error}`);
    }
  }
  if (v.json) console.log(reports.length === 1 ? toJson(reports[0]!) : `[${reports.map(toJson).join(',\n')}]`);
  else if (v.csv) console.log(toCsv(reports));
  else if (v.md) console.log(plain(reports.map(toMarkdown).join('\n\n---\n\n')));
  else if (v.iocs) console.log(reports.map((r) => toIndicatorList(r).split('\n').map((l) => l.split('\t').map(line).join('\t')).join('\n')).join('\n'));
  else console.log(reports.map(render).join(`\n\n${'─'.repeat(60)}\n\n`));

  if (failed) return 2;
  const bad: Verdict[] = failOn === 'suspicious' ? ['suspicious', 'dangerous'] : failOn ? ['dangerous'] : [];
  return reports.some((r) => bad.includes(r.verdict)) ? 1 : 0;
}

main().then((code) => { process.exitCode = code; }, (error: unknown) => {
  console.error(error instanceof Error ? error.message : error);
  process.exitCode = 2;
});
