import DOMPurify from 'dompurify';
import { CircleAlert, CircleCheck, Info, OctagonX, TriangleAlert, type LucideIcon } from 'lucide-react';
import { defaultOptions, type AnalysisOptions, type AuthResult, type Pixels, type Severity, type Verdict } from '../engine';

export type Tone = 'critical' | 'serious' | 'warning' | 'neutral' | 'good';

export const verdictTone: Record<Verdict, Tone> = { dangerous: 'critical', suspicious: 'serious', clear: 'good', unknown: 'neutral' };
export const severityTone: Record<Severity, Tone> = { critical: 'critical', serious: 'serious', warning: 'warning', info: 'neutral', good: 'good' };
export const severityName: Record<Severity, string> = { critical: 'Critical', serious: 'Serious', warning: 'Worth checking', info: 'Note', good: 'Good sign' };
export const toneIcon: Record<Tone, LucideIcon> = { critical: OctagonX, serious: TriangleAlert, warning: CircleAlert, neutral: Info, good: CircleCheck };

export const authTone = (result: AuthResult): Tone =>
  result === 'pass' ? 'good' : result === 'fail' ? 'critical' : result === 'softfail' || result === 'permerror' ? 'serious' : 'neutral';
export const authWord: Record<AuthResult, string> = {
  pass: 'Pass', fail: 'Fail', softfail: 'Soft fail', neutral: 'Neutral', none: 'None', policy: 'Policy', temperror: 'DNS error', permerror: 'Broken', unknown: 'No result',
};

export async function decodeImage(bytes: Uint8Array, mime: string): Promise<Pixels | null> {
  const image = await createImageBitmap(new Blob([bytes.slice()], { type: mime }));
  const scale = Math.min(1, 1400 / Math.max(image.width, image.height));
  const width = Math.max(1, Math.round(image.width * scale));
  const height = Math.max(1, Math.round(image.height * scale));
  const context = new OffscreenCanvas(width, height).getContext('2d')!;
  context.fillStyle = '#fff';
  context.fillRect(0, 0, width, height);
  context.drawImage(image, 0, 0, width, height);
  image.close();
  return { data: context.getImageData(0, 0, width, height).data, width, height };
}

/**
 * Makes email HTML inert. Three separate layers: the sanitizer removes anything active, the policy
 * blocks every network request, and the frame it goes into is fully sandboxed.
 */
export function inertHtml(html: string): string {
  const clean = DOMPurify.sanitize(html, {
    WHOLE_DOCUMENT: false,
    FORBID_TAGS: ['form', 'input', 'button', 'select', 'textarea', 'iframe', 'object', 'embed', 'audio', 'video', 'link', 'meta', 'base', 'svg', 'math'],
    FORBID_ATTR: ['href', 'srcset', 'action', 'formaction', 'background', 'poster', 'ping', 'target', 'autofocus', 'tabindex'],
    ALLOW_DATA_ATTR: false,
  }).replace(/(<img\b[^>]*?)\ssrc="(?!data:image\/)[^"]*"/gi, '$1');
  const policy = "default-src 'none'; img-src data:; style-src 'unsafe-inline'";
  return `<!doctype html><html><head><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="${policy}"><style>body{margin:16px;font:16px/1.5 system-ui,sans-serif;color:#111;background:#fff;overflow-wrap:anywhere}a{color:#00616b;text-decoration:underline}img{max-width:100%;height:auto;min-width:16px;min-height:16px;outline:1px dashed #999}</style></head><body>${clean}</body></html>`;
}

export function download(name: string, type: string, text: string) {
  const url = URL.createObjectURL(new Blob([text], { type }));
  const link = Object.assign(document.createElement('a'), { href: url, download: name });
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export const fileName = (label: string) => label.replace(/\.eml$/i, '').replace(/[^\p{L}\p{N}]+/gu, '-').replace(/^-|-$/g, '').slice(0, 60).toLowerCase() || 'email';

const key = 'email-inspector-options';
const themeKey = 'email-inspector-theme';

/** Dark unless someone picked light. */
export const loadDark = () => { try { return localStorage.getItem(themeKey) !== 'light'; } catch { return true; } };
export const saveDark = (dark: boolean) => { try { localStorage.setItem(themeKey, dark ? 'dark' : 'light'); } catch { /* the choice lasts until the tab closes */ } };

/** Only settings are ever saved. Emails stay in memory and go when the tab closes. */
export function loadOptions(): AnalysisOptions {
  try {
    const saved = JSON.parse(localStorage.getItem(key) ?? '{}') as Partial<AnalysisOptions>;
    const list = (v: unknown) => (Array.isArray(v) ? v.filter((x): x is string => typeof x === 'string') : []);
    return {
      sensitivity: saved.sensitivity === 'relaxed' || saved.sensitivity === 'strict' ? saved.sensitivity : 'balanced',
      liveDns: saved.liveDns === true,
      dnsProvider: saved.dnsProvider === 'google' ? 'google' : 'cloudflare',
      ownDomains: list(saved.ownDomains), protectedNames: list(saved.protectedNames),
      trustedServer: typeof saved.trustedServer === 'string' ? saved.trustedServer : '',
    };
  } catch {
    return defaultOptions;
  }
}

export function saveOptions(options: AnalysisOptions) {
  try { localStorage.setItem(key, JSON.stringify(options)); } catch { /* Private windows may refuse storage. */ }
}

export const formatDate = (iso?: string) =>
  iso ? new Date(iso).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' }) : 'No date';

export const formatSize = (bytes: number) =>
  bytes < 1024 ? `${bytes} bytes` : bytes < 1048576 ? `${(bytes / 1024).toFixed(1)} KB` : `${(bytes / 1048576).toFixed(1)} MB`;
