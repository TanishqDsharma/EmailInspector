import { File, Image } from 'lucide-react';
import { createContext, useContext, useMemo, type ReactNode } from 'react';
import { findPhrases, type LinkInfo, type ReadingBlock, type ReadingRun, type Report } from '../engine';
import { authWord, formatDate, formatSize } from './lib';
import type { Mark } from './regions';

interface Scan { live: boolean; marks: Map<string, Mark>; active: string[]; onPick: (finding: string) => void }
const ScanContext = createContext<Scan>({ live: false, marks: new Map(), active: [], onPick: () => {} });

/** A place in the letter. In the X-ray, anything suspicious is boxed and can be selected. */
function Region({ id, className = '', children }: { id: string; className?: string; children: ReactNode }) {
  const { live, marks, active, onPick } = useContext(ScanContext);
  const mark = marks.get(id);
  // The ordinary view keeps the same box sizes, or long addresses would wrap differently and the drawings would drift apart.
  if (!live || !mark) return <span className={`${className}${mark ? ' region-size' : ''}`} data-region={live ? id : undefined}>{children}</span>;
  return (
    <span role="button" tabIndex={0} data-region={id} title={mark.title} aria-pressed={active.includes(id)}
      className={`${className} region tone-${mark.tone}${active.includes(id) ? ' active' : ''}`}
      onClick={() => onPick(mark.finding)}
      onKeyDown={(e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); onPick(mark.finding); } }}>
      {children}
    </span>
  );
}

/** Lets a long address break after the @ instead of in the middle of a word. */
function Address({ value }: { value: string }) {
  const at = value.indexOf('@') + 1;
  return <b>{value.slice(0, at)}<wbr />{value.slice(at)}</b>;
}

/** Only the end of a host says who owns it, so that part carries the weight. */
export function Host({ link }: { link: LinkInfo }) {
  if (!link.host) return <b>code, not a web page</b>;
  const lead = link.host.endsWith(link.org) ? link.host.slice(0, link.host.length - link.org.length) : '';
  return <>{lead}<b>{lead ? link.org : link.host}</b></>;
}

type Piece = ReadingRun & { phrase?: string };

/** Cuts a block's runs wherever a scam phrase starts or ends. */
function pieces(block: ReadingBlock, known: Set<string>): Piece[] {
  const phrases = findPhrases(block.runs.map((r) => r.text).join('')).filter((p) => known.has(p.id));
  const out: Piece[] = [];
  let offset = 0;
  for (const run of block.runs) {
    const end = offset + run.text.length;
    const cuts = [offset, ...(run.link === undefined ? phrases.flatMap((p) => [p.start, p.end]) : []).filter((c) => c > offset && c < end), end];
    for (let i = 1; i < cuts.length; i++) {
      const from = cuts[i - 1]!;
      const phrase = run.link === undefined ? phrases.find((p) => p.start <= from && p.end > from)?.id : undefined;
      out.push({ ...run, text: run.text.slice(from - offset, cuts[i]! - offset), phrase });
    }
    offset = end;
  }
  return out;
}

function Block({ block, report, known, shown }: { block: ReadingBlock; report: Report; known: Set<string>; shown: Set<number> }) {
  const { marks } = useContext(ScanContext);
  if (block.kind === 'hidden') {
    const text = block.runs.map((r) => r.text).join('');
    return <p className="only-xray hidden-text"><Region id="hidden">{text.length > 260 ? `${text.slice(0, 260)}…` : text}</Region></p>;
  }
  const links = [...new Set(block.runs.flatMap((r) => (r.link === undefined ? [] : [r.link])))].filter((i) => marks.has(`link-${i}`) || shown.has(i));
  const Tag = block.kind === 'heading' ? 'h3' : 'p';
  return (
    <>
      <Tag className={`letter-${block.kind}`}>
        {pieces(block, known).map((p, i) => {
          const body = p.image ? <span className="picture"><Image size={18} aria-hidden />{p.text}</span> : p.strong ? <strong>{p.text}</strong> : p.text;
          if (p.link !== undefined) return <Region key={i} id={`link-${p.link}`} className={`letter-link${p.button ? ' letter-button' : ''}`}>{body}</Region>;
          return p.phrase ? <Region key={i} id={`phrase-${p.phrase}`}>{body}</Region> : <span key={i}>{body}</span>;
        })}
      </Tag>
      {links.map((i) => <p key={i} className="only-xray reveal">opens <Host link={report.links[i]!} /></p>)}
    </>
  );
}

/**
 * The email, drawn twice from the same markup so both drawings line up exactly.
 * Parts that only the scan can see keep their space in the ordinary view but stay blank.
 */
export function Letter({ report, live, marks, active, onPick }: { report: Report } & Scan) {
  const known = useMemo(() => new Set(report.findings.map((f) => f.id)), [report]);
  const shown = useMemo(() => {
    const plain = report.links.flatMap((l, i) => (l.host && l.origin === 'html' && !l.text.includes(l.host) ? [i] : []));
    return new Set(plain.slice(0, 12));
  }, [report]);
  const { from, to, replyTo, authentication: a } = report;
  const name = from?.name || from?.address || 'Unknown sender';
  const reply = replyTo.find((r) => r.address && r.address !== from?.address);
  const files = report.attachments.map((file, i) => ({ file, i })).filter(({ file }) => !file.inline || file.severity !== 'info');
  return (
    <ScanContext value={{ live, marks, active, onPick }}>
      <div className={`letter ${live ? 'letter-xray film' : 'letter-plain'}`}>
        {report.kind === 'email' && <header className="letter-head">
          <h2 className="letter-subject">{report.subject || 'No subject'}</h2>
          <span className="avatar" aria-hidden="true">{name.trim().charAt(0).toUpperCase() || '?'}</span>
          <div className="letter-sender">
            <p className="sender-name">{name}</p>
            <p className="swap">
              <span className="only-plain">to {to[0]?.name || to[0]?.address || 'you'}{to.length > 1 ? ` and ${to.length - 1} more` : ''}</span>
              <span className="only-xray">really <Region id="from"><Address value={from?.address || 'no address'} /></Region></span>
            </p>
            <p className="swap">
              <span className="only-plain">{formatDate(report.date)}</span>
              <span className="only-xray"><Region id="checks">SPF {authWord[a.spf.result].toLowerCase()}, DKIM {authWord[a.dkim.result].toLowerCase()}, DMARC {authWord[a.dmarc.result].toLowerCase()}</Region></span>
            </p>
            {reply && <p className="only-xray">replies go to <Region id="reply"><Address value={reply.address} /></Region></p>}
          </div>
        </header>}
        <div className="letter-body">
          {report.reading.length ? report.reading.map((b, i) => <Block key={i} block={b} report={report} known={known} shown={shown} />)
            : <p className="letter-empty">{report.html ? 'This message has no readable text.' : 'Only headers were provided, so there’s no message to show.'}</p>}
          {report.remoteImages.length > 0 && (
            <p className="only-xray reveal tracker">{report.remoteImages.length === 1 ? 'An outside image' : `${report.remoteImages.length} outside images`} would tell the sender you opened this</p>
          )}
        </div>
        {files.length > 0 && (
          <ul className="letter-files">
            {files.map(({ file, i }) => (
              <li key={i}>
                <Region id={`file-${i}`} className="letter-file"><File size={22} aria-hidden /><span><bdi>{file.name}</bdi><small>{formatSize(file.size)}</small></span></Region>
                <p className="only-xray reveal">{file.entries?.length ? <>holds <b>{file.entries.slice(0, 3).join(', ')}</b></> : file.qr ? <>a QR code for <b>{file.qr[0]}</b></> : file.notes[0] ?? `really a ${file.detectedType}`}</p>
              </li>
            ))}
          </ul>
        )}
      </div>
    </ScanContext>
  );
}
