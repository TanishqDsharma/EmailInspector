import { Parser } from 'htmlparser2';

export interface HtmlFacts {
  text: string;
  hiddenText: string;
  anchors: { href: string; text: string }[];
  forms: string[];
  passwordField: boolean;
  scripts: string[];
  remoteImages: string[];
  redirects: string[];
}

const blocks = new Set(['p', 'div', 'br', 'tr', 'li', 'h1', 'h2', 'h3', 'h4', 'h5', 'h6', 'table', 'section', 'article', 'blockquote', 'hr']);
const voids = new Set(['area', 'base', 'br', 'col', 'embed', 'hr', 'img', 'input', 'link', 'meta', 'source', 'track', 'wbr']);
const silent = new Set(['script', 'style', 'title', 'template', 'noscript']);

function hides(attrs: Record<string, string>): boolean {
  const css = (attrs.style ?? '').toLowerCase().replace(/\s+/g, '');
  return 'hidden' in attrs
    || /display:none|visibility:hidden|mso-hide:all|(?:^|;)opacity:0(?:\.0+)?(?:;|$|!)/.test(css)
    || /font-size:0(?:\.\d+)?(?:px|pt|em|rem|%)?(?:;|$|!)|(?:^|;)max-height:0(?:px)?(?:;|$|!)/.test(css);
}

/** Reads facts from email HTML without ever rendering it. */
export function readHtml(html: string): HtmlFacts {
  const facts: HtmlFacts = { text: '', hiddenText: '', anchors: [], forms: [], passwordField: false, scripts: [], remoteImages: [], redirects: [] };
  const stack: { tag: string; hidden: boolean }[] = [];
  let anchor: { href: string; text: string } | null = null;
  const inside = (names: Set<string>) => stack.some((s) => names.has(s.tag));
  const isHidden = () => stack.some((s) => s.hidden);

  const parser = new Parser({
    onopentag(tag, attrs) {
      if (blocks.has(tag)) facts.text += '\n';
      if (!voids.has(tag)) stack.push({ tag, hidden: hides(attrs) });
      if ((tag === 'a' || tag === 'area') && attrs.href) {
        const link = { href: attrs.href.trim(), text: '' };
        facts.anchors.push(link);
        if (tag === 'a') anchor = link;
      }
      if (tag === 'form') facts.forms.push((attrs.action ?? '').trim());
      if (tag === 'input' && attrs.type?.toLowerCase() === 'password') facts.passwordField = true;
      if (tag === 'script') facts.scripts.push(attrs.src ?? '');
      if (tag === 'img') {
        if (/^(?:https?:)?\/\//i.test(attrs.src ?? '')) facts.remoteImages.push(attrs.src!);
        if (anchor && attrs.alt) anchor.text += ` [image: ${attrs.alt}] `;
      }
      if (tag === 'meta' && /refresh/i.test(attrs['http-equiv'] ?? '')) {
        const url = /url\s*=\s*['"]?([^'"\s]+)/i.exec(attrs.content ?? '')?.[1];
        if (url) facts.redirects.push(url);
      }
      if (Object.keys(attrs).some((k) => /^on[a-z]+$/.test(k))) facts.scripts.push(`inline handler on <${tag}>`);
    },
    ontext(text) {
      const tag = stack[stack.length - 1]?.tag;
      if (tag === 'script') { facts.scripts.push(text); return; }
      if (inside(silent)) return;
      if (isHidden()) { facts.hiddenText += `${text} `; return; }
      facts.text += text;
      if (anchor) anchor.text += text;
    },
    onclosetag(tag) {
      const at = stack.map((s) => s.tag).lastIndexOf(tag);
      if (at >= 0) stack.length = at;
      if (tag === 'a') anchor = null;
      if (blocks.has(tag)) facts.text += '\n';
    },
  }, { decodeEntities: true, lowerCaseTags: true });
  parser.write(html);
  parser.end();

  const tidy = (t: string) => t.replace(/[ \t\u00a0]+/g, ' ').replace(/ ?\n ?/g, '\n').replace(/\n{3,}/g, '\n\n').trim();
  facts.text = tidy(facts.text);
  facts.hiddenText = tidy(facts.hiddenText.replace(/[\u034f\u200b-\u200f\u2060\ufeff\u00ad\u2007]+/g, ' ')).replace(/\s+/g, ' ');
  for (const a of facts.anchors) a.text = a.text.replace(/\s+/g, ' ').trim();
  facts.scripts = facts.scripts.filter((s) => s.trim());
  return facts;
}
