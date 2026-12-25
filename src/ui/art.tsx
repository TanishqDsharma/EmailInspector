import type { Verdict } from '../engine';

/** Colors every small envelope shares. Cool is calm, hot is danger. */
export function Gradients() {
  const stops: Record<string, string[]> = {
    hot: ['#c81fa8', '#f5305f', '#ff7a2f'], warm: ['#ffd65c', '#ffad42', '#ff8a5c'], calm: ['#7af5d6', '#4fd0ff', '#8fb0ff'],
    mute: ['#5b66b8', '#7a6fd0'], paper: ['#ffffff', '#e3e8ff', '#ffdcec'],
  };
  return (
    <svg className="gradients" aria-hidden="true">
      <defs>
        {Object.entries(stops).map(([name, colors]) => (
          <linearGradient key={name} id={`g-${name}`} x1="0" y1="0" x2="1" y2="1">
            {colors.map((c, i) => <stop key={c} offset={i / (colors.length - 1)} stopColor={c} />)}
          </linearGradient>
        ))}
      </defs>
    </svg>
  );
}

/**
 * One envelope per email. What the scan found decides its color and what is inside it:
 * a hook, an unidentified lump, an ordinary letter, or nothing the scan could see through.
 */
export function Parcel({ verdict }: { verdict?: Verdict | 'unread' }) {
  return (
    <svg className={`parcel parcel-${verdict ?? 'closed'}`} viewBox="0 0 64 48" aria-hidden="true">
      <rect className="p-body" x="2" y="5" width="60" height="42" rx="9" />
      <path className="p-flap" d="M4 9 28.500 27.500Q32 30 35.500 27.500L60 9" />
      {verdict === 'dangerous' && <path className="p-hook" d="M42 1v26a10 10 0 0 1-20 0v-7l6 6" />}
      {verdict === 'suspicious' && <g className="p-lump"><ellipse cx="28" cy="29" rx="11" ry="9" /><ellipse cx="38" cy="24" rx="9" ry="8" /></g>}
      {verdict === 'clear' && <path className="p-lines" d="M15 21h34M15 29h34M15 37h20" />}
      {(verdict === 'unknown' || verdict === 'unread') && <path className="p-lines" d="M26 21c0-8 13-8 13 0 0 5-7 5-7 10m0 6v1" />}
    </svg>
  );
}

const shape = <rect x="30" y="40" width="660" height="400" rx="30" />;

/** The envelope as the postman sees it. */
export function PlainEnvelope() {
  return (
    <svg className="big-envelope" viewBox="30 40 660 400" aria-hidden="true">
      <defs>
        <clipPath id="e-plain">{shape}</clipPath>
        <linearGradient id="e-paper" x1="0" y1="0" x2="1" y2="1"><stop stopColor="#f7f9ff" /><stop offset="0.45" stopColor="#cfdcff" /><stop offset="0.75" stopColor="#e2ccff" /><stop offset="1" stopColor="#ffd0e2" /></linearGradient>
        <linearGradient id="e-pocket" x1="0" y1="1" x2="1" y2="0"><stop stopColor="#ffffff" /><stop offset="0.5" stopColor="#dbe4ff" /><stop offset="1" stopColor="#f6d9ff" /></linearGradient>
        <linearGradient id="e-flap" x1="0" y1="0" x2="1" y2="0.6"><stop stopColor="#ffffff" /><stop offset="0.5" stopColor="#e4ecff" /><stop offset="1" stopColor="#ffe3f0" /></linearGradient>
      </defs>
      <g clipPath="url(#e-plain)">
        <rect x="30" y="40" width="660" height="400" fill="url(#e-paper)" />
        <path d="M20 452 322 214q38-28 76 0l302 238Z" fill="url(#e-pocket)" />
        <path className="pe-flap" d="M20 30 326 250q34 24 68 0L700 30Z" fill="url(#e-flap)" />
      </g>
      <g className="pe-seal"><circle cx="360" cy="244" r="36" fill="url(#g-calm)" /><path d="m345 245 11 11 20-23" /></g>
    </svg>
  );
}

/** The same envelope with the scanner on. Everything inside is cool except the hook, which glows. */
export function ScannedEnvelope() {
  return (
    <svg className="big-envelope" viewBox="30 40 660 400" aria-hidden="true">
      <defs>
        <clipPath id="e-scan">{shape}</clipPath>
        <linearGradient id="e-film" x1="0" y1="0" x2="1" y2="1"><stop stopColor="#0d6fb8" /><stop offset="0.45" stopColor="#3a35c4" /><stop offset="1" stopColor="#6a1f9e" /></linearGradient>
        <radialGradient id="e-heat"><stop stopColor="#ffb13d" /><stop offset="0.28" stopColor="#ff5d4f" /><stop offset="0.52" stopColor="#f0267f" stopOpacity="0.9" /><stop offset="0.76" stopColor="#b21fc4" stopOpacity="0.5" /><stop offset="1" stopColor="#6a1f9e" stopOpacity="0" /></radialGradient>
      </defs>
      <g clipPath="url(#e-scan)">
        <rect x="30" y="40" width="660" height="400" fill="url(#e-film)" />
        <path className="film-sheet" d="M92 78h510q14 0 14 14v348H78V92q0-14 14-14Z" />
        <path className="film-sheet" d="M20 452 322 214q38-28 76 0l302 238Z" />
        <path className="film-sheet" d="M20 30 326 250q34 24 68 0L700 30Z" />
        <path className="film-lines" d="M130 122h150M130 156h110M130 226h80M130 260h100M130 294h70M130 370h150" />
        <circle cx="400" cy="250" r="212" fill="url(#e-heat)" />
      </g>
      <g className="film-things">
        <path d="M634 132v170a27 27 0 0 1-54 0V152a17 17 0 0 1 34 0v138a7 7 0 0 1-14 0V166" />
        <circle cx="528" cy="394" r="20" /><path d="M548 394h92M620 394v18M640 394v22" />
      </g>
      <g className="film-hook">
        <path className="wire" d="M478-30v90" />
        <circle cx="478" cy="82" r="16" />
        <path d="M478 100v172a80 80 0 0 1-160 0v-58" />
        <path className="barb" d="m306 230 12-58 48 74-34-12Z" />
      </g>
    </svg>
  );
}
