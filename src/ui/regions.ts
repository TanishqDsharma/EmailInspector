import { unfamiliar, type Finding, type LinkFlag, type Report } from '../engine';
import { severityTone, type Tone } from './lib';

export interface Mark { finding: string; title: string; tone: Tone }

/** The places in the drawn letter that a finding is about. */
export function regionsOf(f: Finding, r: Report): string[] {
  if (f.id === 'reply-to' || f.id === 'return-path') return ['reply', 'from'];
  if (f.category === 'identity') return ['from'];
  if (f.category === 'authentication' || f.category === 'route') return ['checks'];
  if (f.id === 'content-hidden') return ['hidden'];
  if (f.id === 'content-ai') return ['hidden', 'phrase-content-ai'];
  if (f.category === 'content') return [`phrase-${f.id}`];
  if (f.category === 'attachments') {
    return r.attachments.flatMap((a, i) => (f.id === 'attachment-password' ? a.encrypted : f.id === `attachment-${a.severity}`) ? [`file-${i}`] : []);
  }
  if (f.id === 'link-demand') return r.links.flatMap((l, i) => (unfamiliar(l) ? [`link-${i}`] : []));
  const flag = f.id.slice('link-'.length) as LinkFlag;
  return r.links.flatMap((l, i) => (l.flags.includes(flag) ? [`link-${i}`] : []));
}

/** Findings arrive strongest first, so the first one to claim a place decides its color. */
export function markRegions(r: Report): Map<string, Mark> {
  const marks = new Map<string, Mark>();
  for (const f of r.findings) {
    if (!f.points) continue;
    for (const region of regionsOf(f, r)) if (!marks.has(region)) marks.set(region, { finding: f.id, title: f.title, tone: severityTone[f.severity] });
  }
  return marks;
}
