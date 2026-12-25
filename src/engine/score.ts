import type { Category, Finding, Kind, Sensitivity, Severity, Verdict } from './types';

/** Each category has a ceiling, so repeating the same kind of sign stops adding points. */
const caps: Record<Category, number> = { authentication: 35, identity: 50, route: 10, links: 45, attachments: 60, content: 40 };

export const thresholds: Record<Sensitivity, { suspicious: number; dangerous: number }> = {
  relaxed: { suspicious: 35, dangerous: 75 },
  balanced: { suspicious: 25, dangerous: 60 },
  strict: { suspicious: 14, dangerous: 45 },
};

/** Bare text can only score on wording and links, so it takes fewer points to call it malicious. */
export const limitsFor = (sensitivity: Sensitivity, kind: Kind) => {
  const { suspicious, dangerous } = thresholds[sensitivity];
  return { suspicious, dangerous: kind === 'message' ? Math.round(dangerous * 0.75) : dangerous };
};

const rank: Severity[] = ['critical', 'serious', 'warning', 'info', 'good'];

export const sortFindings = (findings: Finding[]) =>
  [...findings].sort((a, b) => rank.indexOf(a.severity) - rank.indexOf(b.severity) || b.points - a.points);

export function score(findings: Finding[], sensitivity: Sensitivity, enoughEvidence: boolean, kind: Kind = 'email') {
  const cap = (c: Category) => (kind === 'message' && c === 'content' ? 60 : caps[c]);
  const categoryScores = Object.fromEntries((Object.keys(caps) as Category[]).map((c) =>
    [c, Math.min(cap(c), findings.filter((f) => f.category === c).reduce((sum, f) => sum + f.points, 0))])) as Record<Category, number>;
  const total = Math.min(100, Object.values(categoryScores).reduce((a, b) => a + b, 0));
  const limit = limitsFor(sensitivity, kind);
  const critical = findings.some((f) => f.severity === 'critical');
  const verdict: Verdict = critical || total >= limit.dangerous ? 'dangerous'
    : total >= limit.suspicious ? 'suspicious'
      : enoughEvidence ? 'clear' : 'unknown';
  return { categoryScores, score: critical ? Math.max(total, limit.dangerous) : total, verdict };
}

export const verdictText: Record<Verdict, { label: string; headline: string }> = {
  dangerous: { label: 'Likely malicious', headline: 'Don’t trust this email' },
  suspicious: { label: 'Suspicious', headline: 'Be careful with this email' },
  clear: { label: 'No major warning signs', headline: 'Nothing serious stands out' },
  unknown: { label: 'Not enough to judge', headline: 'The sender can’t be confirmed' },
};

export const headlineFor = (verdict: Verdict, kind: Kind = 'email'): string =>
  kind === 'email' ? verdictText[verdict].headline
    : verdict === 'unknown' ? 'Not enough to be sure' : verdictText[verdict].headline.replace('email', 'message');

/** The strongest findings as one sentence. */
export const topReasons = (findings: Finding[]): string =>
  `${findings.filter((f) => f.points > 0).slice(0, 3).map((f, i) => (i ? f.title.charAt(0).toLowerCase() + f.title.slice(1) : f.title)).join('; ')}.`;

/** Names the likely scam, when the evidence points to one. */
export function nameTactic(findings: Finding[], verdict: Verdict): string | undefined {
  if (verdict === 'clear' || verdict === 'unknown') return undefined;
  const has = (...ids: string[]) => ids.some((id) => findings.some((f) => f.id === id));
  if (has('attachment-critical', 'attachment-password')) return 'Malware delivery';
  if (has('content-extortion')) return 'Extortion scam';
  if (has('content-gift-cards')) return 'Gift card scam';
  if (has('content-code')) return 'Account takeover';
  if (has('content-new-number')) return 'New number scam';
  if (has('content-callback')) return 'Callback scam';
  if (has('link-qr')) return 'QR code phishing';
  if (has('content-payment') && has('protected-name', 'reply-to', 'lookalike', 'dmarc-fail', 'own-domain')) return 'Payment fraud';
  if (has('content-credentials') && findings.some((f) => f.category === 'links' && f.points >= 10)) return 'Credential phishing';
  if (has('protected-name', 'own-domain', 'brand', 'lookalike', 'name-address')) return 'Impersonation';
  if (has('attachment-serious')) return 'Malware delivery';
  if (has('content-delivery')) return 'Delivery scam';
  if (has('content-prize')) return 'Prize scam';
  if (has('content-job')) return 'Job scam';
  return undefined;
}

export function nextSteps(verdict: Verdict, tactic: string | undefined, liveDns: boolean, kind: Kind = 'email'): string[] {
  if (kind === 'message' && verdict === 'unknown') {
    return [
      'If it asks for money, a code or a sign-in, check with the sender on a number or site you already know.',
      'If this came from an email, analyze the original file instead. It shows who really sent it.',
    ];
  }
  if (verdict === 'clear') {
    return ['Still check that you expected this message. A hijacked account passes every technical check.'];
  }
  if (verdict === 'unknown') {
    return [
      ...(liveDns ? [] : ['Turn on live DNS checks in options, then scan it again.']),
      'Use the full original message, not a forwarded copy. Forwarding removes the evidence.',
      'If it asks for anything, confirm with the sender another way.',
    ];
  }
  const steps: Record<string, string> = {
    'Malware delivery': 'Don’t open the attachment. If someone already has, disconnect that device from the network and call IT.',
    'Extortion scam': 'Don’t pay or reply. Change any password it quotes that you still use.',
    'Gift card scam': 'Don’t buy or send any codes. Call the person it claims to be from.',
    'Account takeover': 'Don’t share the code. Whoever has it can take over your account.',
    'New number scam': 'Don’t send money. Call the person on the number you already have for them.',
    'Delivery scam': 'Don’t pay through its link. Track the parcel on the courier’s own site or app.',
    'Prize scam': 'Don’t pay a fee or give card details to claim anything.',
    'Job scam': 'Don’t pay to start or share your ID. Look the job up on the company’s own site.',
    'Callback scam': 'Don’t call the number. Check for the charge in your real account instead.',
    'QR code phishing': 'Don’t scan the code.',
    'Payment fraud': 'Don’t pay or change any bank details. Call the person on a number you already have.',
    'Credential phishing': 'Don’t sign in through its links. If you already did, change that password now and sign out other sessions.',
  };
  return [
    (tactic && steps[tactic]) || 'Don’t open its links or attachments, and don’t reply.',
    kind === 'message' ? 'Block the sender and report the message in the app it came from, then delete it.'
      : 'Report it to your security team or with your mail app’s “Report phishing” button, then delete it.',
    ...(verdict === 'suspicious' ? ['If you think it’s real, contact the sender using details you already have.'] : []),
  ];
}
