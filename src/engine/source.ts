import type { RawHeader } from './types';

export interface Source {
  headers: RawHeader[];
  /** Body with CRLF line endings, one char per byte. */
  body: string;
  bytes: Uint8Array;
  hasBody: boolean;
}

export const toBinary = (bytes: Uint8Array): string => {
  let out = '';
  for (let i = 0; i < bytes.length; i += 0x8000) {
    out += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  }
  return out;
};

export const fromBinary = (text: string): Uint8Array<ArrayBuffer> => {
  const out = new Uint8Array(text.length);
  for (let i = 0; i < text.length; i++) out[i] = text.charCodeAt(i) & 0xff;
  return out;
};

const headerLine = /^[!-9;-~]+[ \t]*:/;

/**
 * Finds where the message really starts. Copying from Gmail's "Show original" page
 * puts a summary table above the headers, and mbox files start with a "From " line.
 */
function trimPreamble(text: string): string {
  let out = text.replace(/^\u00ef\u00bb\u00bf/, '').replace(/^(?:[ \t]*\r\n)+/, '');
  if (/^(?:Original Message|Download Original)\b/i.test(out)) {
    const start = out.search(/^(?:Delivered-To|Return-Path|Received|X-Received|ARC-Seal):/m);
    if (start > 0) out = out.slice(start);
  }
  if (/^From \S+/.test(out)) out = out.slice(out.indexOf('\r\n') + 2);
  return out;
}

export function readSource(input: Uint8Array | string): Source {
  const bytes = typeof input === 'string' ? new TextEncoder().encode(input) : input;
  if (bytes[0] === 0xd0 && bytes[1] === 0xcf && bytes[2] === 0x11 && bytes[3] === 0xe0) {
    throw new Error('This is an Outlook .msg file, which isn’t supported yet. In Outlook, save or export the message as .eml, or paste its internet headers.');
  }
  const text = trimPreamble(toBinary(bytes).replace(/\r\n|\r|\n/g, '\r\n'));
  const gap = text.startsWith('\r\n') ? 0 : text.indexOf('\r\n\r\n');
  const head = gap < 0 ? text : text.slice(0, gap);
  const body = gap < 0 ? '' : text.slice(gap + (gap === 0 ? 2 : 4));

  const headers: RawHeader[] = [];
  for (const line of head.split('\r\n')) {
    const last = headers[headers.length - 1];
    if (/^[ \t]/.test(line) && last) {
      last.raw += `\r\n${line}`;
    } else if (headerLine.test(line)) {
      headers.push({ name: line.slice(0, line.indexOf(':')).trim(), value: '', raw: line });
    }
  }
  const utf8 = new TextDecoder();
  for (const h of headers) {
    const value = h.raw.slice(h.raw.indexOf(':') + 1).replace(/\r\n[ \t]+/g, ' ').trim();
    h.value = utf8.decode(fromBinary(value));
  }
  if (!headers.length) {
    throw new Error('No email headers found. Paste the full original message, starting with lines such as “Received:” or “From:”.');
  }
  return { headers, body, bytes: fromBinary(text), hasBody: body.trim().length > 0 };
}

export const headerValues = (headers: RawHeader[], name: string) =>
  headers.filter((h) => h.name.toLowerCase() === name.toLowerCase()).map((h) => h.value);

export const headerValue = (headers: RawHeader[], name: string): string | undefined =>
  headerValues(headers, name)[0];
