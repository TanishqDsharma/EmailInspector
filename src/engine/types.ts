export type Severity = 'critical' | 'serious' | 'warning' | 'info' | 'good';
export type Category = 'authentication' | 'identity' | 'route' | 'links' | 'attachments' | 'content';
export type Verdict = 'dangerous' | 'suspicious' | 'clear' | 'unknown';

export interface Finding {
  id: string;
  category: Category;
  severity: Severity;
  title: string;
  detail: string;
  evidence?: string[];
  /** Risk points before the per-category cap is applied. */
  points: number;
  /** MITRE ATT&CK technique, where one clearly applies. */
  technique?: { id: string; name: string };
}

export interface RawHeader {
  name: string;
  /** Unfolded value, exactly as sent (encoded words are not decoded). */
  value: string;
  /** Original text including folding, one char per byte. Needed for DKIM. */
  raw: string;
}

export interface Address {
  name: string;
  address: string;
  domain: string;
  /** Registrable domain, e.g. "example.co.uk". */
  org: string;
}

export interface Hop {
  index: number;
  helo?: string;
  rdns?: string;
  ip?: string;
  ipKind?: IpKind;
  by?: string;
  protocol?: string;
  encrypted: boolean | null;
  id?: string;
  recipient?: string;
  date?: string;
  /** Seconds since the previous hop. Negative means clocks disagree. */
  delay?: number;
  raw: string;
}

export type IpKind = 'public' | 'private' | 'loopback' | 'link-local' | 'reserved';

export type AuthResult =
  | 'pass' | 'fail' | 'softfail' | 'neutral' | 'none' | 'policy'
  | 'temperror' | 'permerror' | 'unknown';

export interface AuthCheck {
  result: AuthResult;
  domain?: string;
  /** Does the authenticated domain match the visible From domain? */
  aligned: boolean | null;
  /** Who says so: a server in the headers, or this tool. */
  source: 'reported' | 'verified' | 'none';
  detail: string;
}

export interface DkimSignature {
  domain: string;
  selector: string;
  algorithm: string;
  signedHeaders: string[];
  bodyHash: 'match' | 'mismatch' | 'unsupported' | 'no-body';
  signature: 'valid' | 'invalid' | 'not-checked' | 'no-key' | 'unsupported' | 'error';
  partialBody: boolean;
  expired: boolean;
  note?: string;
}

export interface Authentication {
  spf: AuthCheck;
  dkim: AuthCheck;
  dmarc: AuthCheck & { policy?: string };
  signatures: DkimSignature[];
  reporter?: string;
  /** Whether the reporting server matches a server on the delivery route. */
  reporterTrusted: boolean;
}

export type LinkFlag =
  | 'text-mismatch' | 'ip-host' | 'punycode' | 'userinfo' | 'shortener' | 'script-url'
  | 'lookalike' | 'brand-subdomain' | 'open-redirect' | 'recipient-in-url' | 'free-hosting'
  | 'download' | 'insecure' | 'qr' | 'form' | 'wrapped';

export interface LinkInfo {
  url: string;
  /** Destination after removing known link-scanner wrappers. */
  target: string;
  text: string;
  host: string;
  org: string;
  origin: 'html' | 'text' | 'qr' | 'form' | 'attachment';
  flags: LinkFlag[];
  notes: string[];
  count: number;
}

export interface AttachmentInfo {
  name: string;
  declaredType: string;
  detectedType: string;
  size: number;
  sha256: string;
  inline: boolean;
  entries?: string[];
  encrypted?: boolean;
  qr?: string[];
  notes: string[];
  severity: Severity;
}

export interface Coverage {
  check: string;
  status: 'done' | 'skipped' | 'missing';
  note: string;
}

export interface Indicator {
  type: 'domain' | 'ip' | 'url' | 'email' | 'sha256';
  value: string;
  context: string;
}

/** The message as plain structure: enough to draw it without rendering any of its HTML. */
export interface ReadingRun { text: string; link?: number; strong?: boolean; button?: boolean; image?: boolean }
export interface ReadingBlock { kind: 'text' | 'heading' | 'item' | 'hidden'; runs: ReadingRun[] }

/** A message is bare text, such as an SMS, with nothing to show who sent it. */
export type Kind = 'email' | 'message';

export interface Report {
  id: string;
  kind: Kind;
  label: string;
  analyzedAt: string;
  verdict: Verdict;
  score: number;
  headline: string;
  summary: string;
  tactic?: string;
  actions: string[];
  findings: Finding[];
  categoryScores: Record<Category, number>;
  subject: string;
  date?: string;
  from?: Address;
  to: Address[];
  replyTo: Address[];
  returnPath?: string;
  messageId?: string;
  authentication: Authentication;
  hops: Hop[];
  links: LinkInfo[];
  remoteImages: string[];
  attachments: AttachmentInfo[];
  text: string;
  html?: string;
  reading: ReadingBlock[];
  headers: RawHeader[];
  coverage: Coverage[];
  indicators: Indicator[];
  options: AnalysisOptions;
}

export type Sensitivity = 'relaxed' | 'balanced' | 'strict';

export interface AnalysisOptions {
  sensitivity: Sensitivity;
  /** Look up SPF, DKIM and DMARC records now. Off means nothing leaves the device. */
  liveDns: boolean;
  dnsProvider: 'cloudflare' | 'google';
  /** Domains your organisation owns. */
  ownDomains: string[];
  /** People likely to be impersonated, such as executives. */
  protectedNames: string[];
  /** Name your mail server uses in Authentication-Results, if known. */
  trustedServer: string;
}

export const defaultOptions: AnalysisOptions = {
  sensitivity: 'balanced',
  liveDns: false,
  dnsProvider: 'cloudflare',
  ownDomains: [],
  protectedNames: [],
  trustedServer: '',
};

export interface Pixels { data: Uint8ClampedArray; width: number; height: number }

export interface Environment {
  resolver?: Resolver;
  /** Decodes an image so QR codes inside it can be read. */
  decodeImage?: (bytes: Uint8Array, mime: string) => Promise<Pixels | null>;
}

export interface Resolver {
  txt(name: string): Promise<string[]>;
  a(name: string): Promise<string[]>;
  aaaa(name: string): Promise<string[]>;
  mx(name: string): Promise<string[]>;
}
