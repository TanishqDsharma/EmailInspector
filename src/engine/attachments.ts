import jsQR from 'jsqr';
import { readHtml } from './html';
import { toBinary } from './source';
import type { AttachmentInfo, Environment, Finding, Severity } from './types';

export interface RawAttachment { name: string; type: string; inline: boolean; bytes: Uint8Array }

const starts = (b: Uint8Array, ...sig: number[]) => sig.every((v, i) => b[i] === v);

function sniff(bytes: Uint8Array, head: string): string {
  if (starts(bytes, 0x4d, 0x5a)) return 'Windows program';
  if (starts(bytes, 0x7f, 0x45, 0x4c, 0x46)) return 'Linux program';
  if (head.includes('%PDF-')) return 'PDF';
  if (starts(bytes, 0x50, 0x4b, 3, 4) || starts(bytes, 0x50, 0x4b, 5, 6)) return 'ZIP archive';
  if (starts(bytes, 0xd0, 0xcf, 0x11, 0xe0)) return 'Older Office file';
  if (starts(bytes, 0x52, 0x61, 0x72, 0x21)) return 'RAR archive';
  if (starts(bytes, 0x37, 0x7a, 0xbc, 0xaf)) return '7-Zip archive';
  if (starts(bytes, 0x1f, 0x8b)) return 'GZIP archive';
  if (starts(bytes, 0x4c, 0, 0, 0, 1, 0x14, 2, 0)) return 'Windows shortcut';
  if (starts(bytes, 0xe4, 0x52, 0x5c, 0x7b)) return 'OneNote notebook';
  if (toBinary(bytes.subarray(32769, 32774)) === 'CD001') return 'Disk image';
  if (starts(bytes, 0x89, 0x50, 0x4e, 0x47)) return 'PNG image';
  if (starts(bytes, 0xff, 0xd8, 0xff)) return 'JPEG image';
  if (head.startsWith('GIF8')) return 'GIF image';
  if (head.startsWith('RIFF') && head.slice(8, 12) === 'WEBP') return 'WebP image';
  const text = head.replace(/^\u00ef\u00bb\u00bf/, '').trimStart().toLowerCase();
  if (/^(?:<!--[\s\S]*?-->\s*)*(?:<!doctype html|<html|<head|<body|<script|<meta)/.test(text)) return 'Web page';
  if (/^(?:<\?xml[\s\S]*?\?>\s*)?(?:<!--[\s\S]*?-->\s*)*(?:<!doctype svg[^>]*>\s*)?<svg/.test(text)) return 'SVG image';
  if (text.startsWith('begin:vcalendar')) return 'Calendar invitation';
  if (text.startsWith('{\\rtf')) return 'Rich text document';
  return '';
}

/** Lists a ZIP's contents from its central directory, without unpacking anything. */
export function listZip(bytes: Uint8Array): { names: string[]; encrypted: boolean } {
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const names: string[] = [];
  let encrypted = false;
  let end = -1;
  for (let i = bytes.length - 22; i >= Math.max(0, bytes.length - 66000); i--) {
    if (view.getUint32(i, true) === 0x06054b50) { end = i; break; }
  }
  if (end < 0) return { names, encrypted };
  let at = view.getUint32(end + 16, true);
  const total = Math.min(view.getUint16(end + 10, true), 2000);
  for (let n = 0; n < total && at + 46 <= bytes.length && view.getUint32(at, true) === 0x02014b50; n++) {
    if (view.getUint16(at + 8, true) & 1) encrypted = true;
    const len = view.getUint16(at + 28, true);
    names.push(new TextDecoder().decode(bytes.subarray(at + 46, at + 46 + len)));
    at += 46 + len + view.getUint16(at + 30, true) + view.getUint16(at + 32, true);
  }
  return { names, encrypted };
}

const runnable = /\.(?:exe|com|scr|pif|msi|msix|appx|bat|cmd|ps1|psm1|vbs|vbe|js|jse|wsf|wsh|hta|cpl|jar|lnk|reg|dll|xll|application|gadget|inf|sct|url|library-ms|search-ms|settingcontent-ms|appref-ms|chm|apk|dmg|pkg|command|scpt|sh)$/i;
const containers = /\.(?:iso|img|vhdx?|one|onepkg|cab|ace|arj|r\d\d|uue|z|lzh|udf|wim)$/i;
const macros = /\.(?:docm|dotm|xlsm|xltm|xlam|pptm|potm|ppam|ppsm|sldm)$/i;
const harmless = /\.(?:pdf|docx?|xlsx?|pptx?|txt|csv|jpe?g|png|gif|rtf|html?|mp[34]|wav|zip)$/i;

const expected: Record<string, RegExp> = {
  PDF: /\.pdf$/i, 'PNG image': /\.png$/i, 'JPEG image': /\.jpe?g$/i, 'GIF image': /\.gif$/i, 'WebP image': /\.webp$/i, 'SVG image': /\.svgz?$/i,
  'ZIP archive': /\.(?:zip|docx|docm|dotx|dotm|xlsx|xlsm|xltx|xlsb|pptx|pptm|odt|ods|odp|jar|apk|epub|msix|vsdx|xll|kmz)$/i,
  'Older Office file': /\.(?:doc|dot|xls|xlt|ppt|pps|msg|msi|vsd|pub|db)$/i, 'Web page': /\.(?:html?|xhtml|shtml|mht|mhtml|hta)$/i,
};

async function inspect(raw: RawAttachment, env: Environment): Promise<{ info: AttachmentInfo; urls: { url: string; origin: 'qr' | 'attachment' }[] }> {
  const { bytes } = raw;
  const head = toBinary(bytes.subarray(0, 1024));
  const detected = sniff(bytes, head);
  const notes: { note: string; severity: Severity }[] = [];
  const urls: { url: string; origin: 'qr' | 'attachment' }[] = [];
  const warn = (severity: Severity, note: string) => notes.push({ note, severity });
  const digest = await crypto.subtle.digest('SHA-256', bytes.slice());
  const info: AttachmentInfo = {
    name: raw.name, declaredType: raw.type, detectedType: detected || raw.type || 'Unknown', size: bytes.length, inline: raw.inline,
    sha256: [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, '0')).join(''), notes: [], severity: 'info',
  };

  if (/[\u202a-\u202e\u2066-\u2069]/.test(raw.name)) warn('critical', 'The name contains a hidden character that reverses text, which disguises the real file type.');
  const name = raw.name.replace(/[\u202a-\u202e\u2066-\u2069]/g, '').trim();
  const inner = name.replace(/\.[^.]+$/, '');
  if (runnable.test(name) || /program|shortcut/.test(detected)) {
    warn('critical', harmless.test(inner) ? `Named to look like a ${inner.split('.').pop()!.toUpperCase()}, but it’s a program.` : 'Can run code as soon as it’s opened.');
  }
  if (containers.test(name) || /Disk image|OneNote/.test(detected)) warn('serious', 'A container type often used to carry malware past security checks.');
  if (macros.test(name)) warn('serious', 'An Office file that can contain macros.');
  const pattern = expected[detected];
  if (pattern && /\.[a-z0-9]{2,5}$/i.test(name) && !pattern.test(name) && !runnable.test(name)) {
    warn('serious', `The contents are a ${detected}, which doesn’t match the file name.`);
  }

  if (detected === 'ZIP archive') {
    const { names, encrypted } = listZip(bytes);
    info.entries = names.slice(0, 200);
    info.encrypted = encrypted;
    if (encrypted) warn('serious', 'Password-protected, so mail scanners can’t look inside.');
    if (names.some((n) => /vbaProject\.bin$/i.test(n)) && !macros.test(name)) warn('serious', 'Contains Office macros.');
    const bad = names.filter((n) => runnable.test(n));
    if (bad.length && !/\.(?:jar|apk|msix)$/i.test(name)) warn('critical', `Contains a program or script: ${bad.slice(0, 3).join(', ')}`);
  }
  if (detected === 'Older Office file' && /V\0B\0A\0|_VBA_PROJECT|V\0B\0A/.test(toBinary(bytes.subarray(0, 4_000_000)))) warn('serious', 'Contains Office macros.');
  if (detected === 'PDF') {
    const body = toBinary(bytes.subarray(0, 8_000_000));
    if (/\/(?:JavaScript|JS)\b/.test(body)) warn('serious', 'The PDF contains JavaScript.');
    if (/\/Launch\b/.test(body)) warn('serious', 'The PDF can start another program.');
    if (/\/EmbeddedFiles?\b/.test(body)) warn('warning', 'The PDF has another file inside it.');
    if (/\/Encrypt\b/.test(body)) warn('warning', 'The PDF is encrypted, so scanners may not be able to read it.');
    for (const m of body.matchAll(/\/URI\s*\(((?:[^()\\]|\\.)*)\)/g)) urls.push({ url: m[1]!.replace(/\\(.)/g, '$1'), origin: 'attachment' });
  }
  if (detected === 'Web page' || detected === 'SVG image') {
    const body = new TextDecoder().decode(bytes.subarray(0, 4_000_000));
    const page = readHtml(body);
    const code = page.scripts.join('\n');
    if (/\batob\b|\bBlob\b|createObjectURL|msSaveOrOpenBlob|\bunescape\b|\beval\b|fromCharCode/.test(code)) warn('critical', 'Contains code that unpacks hidden data when opened, a method known as HTML smuggling.');
    else if (page.scripts.length) warn('serious', 'Contains scripts that run when opened.');
    else if (detected === 'Web page') warn('warning', 'Opens a web page from your own device, which avoids link checks.');
    if (page.passwordField) warn('critical', 'Contains a password form.');
    for (const url of [...page.anchors.map((a) => a.href), ...page.forms, ...page.redirects]) if (/^https?:/i.test(url)) urls.push({ url, origin: 'attachment' });
  }
  if (/^(?:PNG|JPEG|GIF|WebP) image$/.test(detected) && env.decodeImage && bytes.length < 15_000_000) {
    const mime = { 'PNG image': 'image/png', 'JPEG image': 'image/jpeg', 'GIF image': 'image/gif' }[detected] ?? 'image/webp';
    const pixels = await env.decodeImage(bytes, mime).catch(() => null);
    const code = pixels && jsQR(pixels.data, pixels.width, pixels.height)?.data;
    if (code) {
      info.qr = [code];
      warn('warning', 'Contains a QR code.');
      if (/^https?:/i.test(code)) urls.push({ url: code, origin: 'qr' });
    }
  }
  const order: Severity[] = ['critical', 'serious', 'warning', 'info'];
  notes.sort((a, b) => order.indexOf(a.severity) - order.indexOf(b.severity));
  info.notes = notes.map((n) => n.note);
  info.severity = notes[0]?.severity ?? 'info';
  return { info, urls };
}

export async function readAttachments(list: RawAttachment[], env: Environment) {
  const results = await Promise.all(list.map((a) => inspect(a, env)));
  return {
    attachments: results.map((r) => r.info),
    urls: results.flatMap((r) => r.urls.map((u) => ({ ...u, label: `In ${r.info.name}` }))),
  };
}

export function attachmentFindings(attachments: AttachmentInfo[], text: string): Finding[] {
  const out: Finding[] = [];
  const technique = { id: 'T1566.001', name: 'Spearphishing Attachment' };
  const groups = [
    { severity: 'critical' as const, points: 50, title: 'Dangerous attachment', detail: 'Don’t open this file. It can run code or steal a password.' },
    { severity: 'serious' as const, points: 28, title: 'Risky attachment', detail: 'This type of file is often used to deliver malware.' },
    { severity: 'warning' as const, points: 6, title: 'Attachment worth checking', detail: 'Not dangerous in itself, but confirm the sender before you open it.' },
  ];
  for (const g of groups) {
    const hits = attachments.filter((a) => a.severity === g.severity);
    if (hits.length) {
      out.push({
        ...g, id: `attachment-${g.severity}`, category: 'attachments', technique,
        title: hits.length > 1 ? `${hits.length} ${g.title.toLowerCase()}s` : g.title,
        evidence: hits.map((a) => `${a.name}\n${a.notes[0]}`),
      });
    }
  }
  if (attachments.some((a) => a.encrypted) && /\b(?:password|passcode|pin)\b\s*(?:is|:|-)?\s*\S+/i.test(text)) {
    out.push({
      id: 'attachment-password', category: 'attachments', severity: 'serious', points: 20, technique,
      title: 'The email gives the password for a locked file',
      detail: 'Locking a file and sending its password in the same message adds no security. It only stops scanners from checking the file.',
    });
  }
  return out;
}
