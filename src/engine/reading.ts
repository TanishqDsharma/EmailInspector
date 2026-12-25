import type { HtmlFacts } from './html';
import { textLinks } from './links';
import type { LinkInfo, ReadingBlock, ReadingRun } from './types';

const invisible = /[\u034f\u00ad\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff]/g;

/** Tidies spacing across a block's runs, the way a browser would. */
function tidy(runs: ReadingRun[], keepLines: boolean): ReadingRun[] {
  let open = false;
  const out: ReadingRun[] = [];
  for (const run of runs) {
    let text = run.text.replace(invisible, '').replace(keepLines ? /[^\S\n]+/g : /\s+/g, ' ');
    if (!open) text = text.trimStart();
    if (!text) continue;
    open = !/\s$/.test(text);
    out.push({ ...run, text });
  }
  const last = out[out.length - 1];
  if (last) last.text = last.text.trimEnd();
  return out.filter((r) => r.text);
}

/** Rebuilds the message as headings, paragraphs and links, for drawing without touching its HTML. */
export function readMessage(html: HtmlFacts | null, text: string, links: LinkInfo[], bare = false): ReadingBlock[] {
  let blocks: ReadingBlock[];
  if (html?.blocks.length) {
    const find = (index: number) => {
      const a = html.anchors[index]!;
      const url = a.href.startsWith('//') ? `https:${a.href}` : a.href;
      return links.findIndex((l) => l.url === url && l.text === a.text);
    };
    blocks = html.blocks.map((b) => ({
      kind: b.kind,
      runs: tidy(b.runs.map(({ anchor, ...run }) => {
        const link = anchor === undefined ? -1 : find(anchor);
        return link < 0 ? run : { ...run, link };
      }), false),
    }));
  } else {
    blocks = text.slice(0, 60_000).split(/\n\s*\n/).map((part) => {
      const runs: ReadingRun[] = [];
      let at = 0;
      for (const { url, shown, index } of textLinks(part, bare)) {
        const link = links.findIndex((l) => l.url === url);
        runs.push({ text: part.slice(at, index) }, link < 0 ? { text: shown } : { text: shown, link });
        at = index + shown.length;
      }
      runs.push({ text: part.slice(at) });
      return { kind: 'text' as const, runs: tidy(runs, true) };
    });
  }
  return blocks.filter((b) => b.runs.length).slice(0, 400);
}
