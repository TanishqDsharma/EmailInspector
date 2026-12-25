import type { HtmlFacts } from './html';
import type { Finding } from './types';

interface Tactic { id: string; title: string; detail: string; severity: Finding['severity']; points: number; patterns: RegExp[] }

const tactics: Tactic[] = [
  {
    id: 'credentials', title: 'Asks you to sign in or confirm your account', severity: 'warning', points: 12,
    detail: 'This is the usual lead-in to a fake sign-in page.',
    patterns: [
      /\b(?:verify|confirm|validate|update|re-?activate|unlock|restore)\s+(?:your|the)\s+(?:\w+\s+){0,2}(?:account|identity|password|mailbox|details|information|credentials|billing)\b/i,
      /\bpassword\s+(?:will\s+expire|expires|has\s+expired|is\s+about\s+to\s+expire|expir\w+)\b/i,
      /\b(?:unusual|suspicious|unauthori[sz]ed)\s+(?:sign-?in|log-?in|activity|access|transaction)\b/i,
      /\bkeep\s+(?:your\s+)?(?:current|same)\s+password\b/i,
      /\bre-?authenticat\w+\b/i, /\b(?:KYC|PAN card)\s+(?:update|verification|expir\w+|pending|suspend\w+)\b/i,
    ],
  },
  {
    id: 'pressure', title: 'Pressures you to act quickly', severity: 'warning', points: 8,
    detail: 'Deadlines and threats are meant to stop you from checking.',
    patterns: [
      /\bwithin\s+(?:the\s+next\s+)?(?:\d+|twenty-four|forty-eight)\s*(?:hours?|hrs?|minutes?)\b/i,
      /\b(?:account|access|mailbox|service)\s+(?:will\s+be|has\s+been|is)\s+(?:\w+\s+)?(?:suspended|closed|locked|disabled|terminated|deactivated|restricted|limited)\b/i,
      /\b(?:immediate(?:ly)?|urgent(?:ly)?)\b[^.\n]{0,40}\b(?:action|attention|response|required|needed|reply|payment)\b/i,
      /\b(?:final|last)\s+(?:notice|warning|reminder)\b/i, /\bavoid\s+(?:suspension|interruption|closure|losing\s+access)\b/i, /\blegal\s+action\b/i,
    ],
  },
  {
    id: 'payment', title: 'Talks about moving money', severity: 'warning', points: 10,
    detail: 'Confirm any payment or change of bank details by calling a number you already have.',
    patterns: [
      /\b(?:new|updated|changed?|revised)\s+(?:bank(?:ing)?|account|payment|wire|remittance)\s+(?:details|information|instructions|account)\b/i,
      /\bchanged?\s+(?:our|my|the)\s+bank\b/i, /\bwire\s+transfer\b/i, /\b(?:overdue|outstanding|unpaid)\s+(?:invoice|payment|balance)\b/i,
      /\bdirect\s+deposit\b/i, /\bprocess\s+(?:a|the|this)\s+(?:\w+\s+)?payment\b/i,
    ],
  },
  {
    id: 'gift-cards', title: 'Asks for gift cards', severity: 'serious', points: 24,
    detail: 'No real business settles a request with gift card codes.',
    patterns: [/\b(?:buy|purchase|get|need|pick\s+up|send)\b[^.\n]{0,60}\bgift\s*cards?\b/i, /\bgift\s*cards?\b[^.\n]{0,80}\b(?:scratch|codes?|photos?|pictures?)\b/i],
  },
  {
    id: 'secrecy', title: 'Tries to keep you from checking with others', severity: 'warning', points: 14,
    detail: 'Requests for secrecy, or claims of being unreachable, are typical when someone poses as a manager.',
    patterns: [
      /\b(?:keep\s+this|this\s+is)\s+(?:strictly\s+)?(?:confidential|between\s+us|private|discreet)\b/i, /\b(?:don['’]?t|do\s+not)\s+(?:tell|inform|mention|discuss|call)\b/i,
      /\b(?:in|heading\s+into)\s+(?:a|back-to-back)\s+meetings?\b[^.\n]{0,60}\b(?:call|phone|talk|email)\b/i, /\bare\s+you\s+(?:available|at\s+your\s+desk|free)\b/i,
    ],
  },
  {
    id: 'callback', title: 'Pushes you to call a phone number', severity: 'warning', points: 14,
    detail: 'In callback scams, a fake charge gets you on the phone with the attacker.',
    patterns: [
      /\b(?:call|contact|dial|phone|reach)\b[^.\n]{0,60}(?:\+?\d[\d\s().-]{8,}\d)[^\n]{0,120}\b(?:cancel|refund|dispute|charge|subscription|unauthori[sz]ed)\b/i,
      /\b(?:renew(?:ed|al)|charged|subscription|refund|cancel)\b[^\n]{0,160}\b(?:call|dial|phone|toll[- ]free|helpline)\b[^\n]{0,40}\+?\d[\d\s().-]{8,}\d/i,
    ],
  },
  {
    id: 'extortion', title: 'Threatens to release something about you', severity: 'serious', points: 34,
    detail: 'These messages are sent in bulk, and the claims are almost always invented. Don’t pay or reply.',
    patterns: [
      /\b(?:recorded|filmed|captured)\s+(?:you|a\s+video|your\s+(?:screen|webcam|camera))\b/i, /\b(?:access|control)\s+(?:to|of|over)\s+your\s+(?:webcam|camera|device)s?\b/i,
      /\b(?:send|transfer|pay)\b[^.\n]{0,60}\b(?:bitcoin|btc|usdt|monero)\b/i,
    ],
  },
];

const aiInstruction = /\b(?:ignore|disregard|forget)\s+(?:all\s+|any\s+)?(?:previous|prior|earlier|above|your)\s+(?:instructions?|prompts?|rules)\b|\b(?:you\s+are|as)\s+an?\s+(?:AI|language\s+model|LLM)\b[^.\n]{0,80}\b(?:must|should|classify|mark|respond|summari[sz]e)\b|\b(?:classify|mark|treat|report)\s+this\s+(?:email|message)\s+as\s+(?:safe|legitimate|benign|trusted)\b/i;

export function contentFindings(subject: string, text: string, html: HtmlFacts | null): Finding[] {
  const out: Finding[] = [];
  const invisible = /(\p{L})[\u200b-\u200d\u2060\ufeff\u00ad](?=\p{Script=Latin})/gu;
  const everything = `${subject}\n${text}`;
  const clean = everything.replace(/[\u200b-\u200f\u2060\ufeff\u00ad]/g, '').replace(/[^\S\n]+/g, ' ');
  for (const t of tactics) {
    const quotes = t.patterns.map((p) => p.exec(clean)).filter((m) => !!m).map((m) => excerpt(clean, m.index, m[0].length));
    if (quotes.length) {
      out.push({
        id: `content-${t.id}`, category: 'content', severity: t.severity, title: t.title, detail: t.detail,
        points: t.points + Math.min(quotes.length - 1, 2) * 3, evidence: quotes.filter((q, i) => !quotes.some((o, j) => j !== i && o.includes(q.slice(1, -1).replace(/^…|…$/g, '')) && (o !== q || j < i))).slice(0, 4),
      });
    }
  }
  const hidden = html?.hiddenText ?? '';
  const command = aiInstruction.exec(hidden) ?? aiInstruction.exec(clean);
  if (command) {
    const unseen = aiInstruction.test(hidden);
    out.push({
      id: 'content-ai', category: 'content', severity: 'serious', points: unseen ? 32 : 20,
      title: unseen ? 'Hidden instructions aimed at AI assistants' : 'Contains instructions aimed at AI assistants',
      detail: 'The text tries to steer an AI tool that reads your mail. Don’t rely on an AI summary of this message.',
      evidence: [command[0]],
    });
  }
  const splits = everything.match(invisible)?.length ?? 0;
  if (splits > 3) {
    out.push({
      id: 'content-invisible', category: 'content', severity: 'serious', points: 20,
      title: 'Words are broken up with invisible characters', detail: 'This looks normal to you but stops filters from recognising words.', evidence: [`${splits} hidden breaks inside words`],
    });
  }
  if (hidden.length > 400) {
    out.push({
      id: 'content-hidden', category: 'content', severity: 'info', points: 3,
      title: 'Contains text you can’t see', detail: 'Newsletters hide a short preview line. Longer hidden text is sometimes added to confuse filters.',
      evidence: [`${hidden.length.toLocaleString('en')} hidden characters, starting “${hidden.slice(0, 120)}…”`],
    });
  }
  if (html?.scripts.length) {
    out.push({
      id: 'content-script', category: 'content', severity: 'serious', points: 20,
      title: 'The email contains scripts', detail: 'Mail programs block scripts, so genuine senders don’t include them.',
    });
  }
  return out;
}

/** Quotes a match with a little context, cut at whole words. */
function excerpt(text: string, at: number, length: number): string {
  const lineStart = text.lastIndexOf('\n', at) + 1;
  const next = text.indexOf('\n', at + length);
  const lineEnd = next < 0 ? text.length : next;
  let start = Math.max(lineStart, at - 50);
  let end = Math.min(lineEnd, at + length + 50);
  while (start > lineStart && start < at && /\S/.test(text[start - 1]!)) start++;
  while (end < lineEnd && end > at + length && /\S/.test(text[end]!)) end--;
  return `“${start > lineStart ? '…' : ''}${text.slice(start, end).trim()}${end < lineEnd ? '…' : ''}”`;
}
