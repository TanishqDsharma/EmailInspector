import { ArrowDown, Download, Lock, LockOpen } from 'lucide-react';
import { useMemo, useState } from 'react';
import { defang, entryHop, formatDelay, toCsv, toIndicatorList, toJson, toMarkdown, type AuthCheck, type DkimSignature, type LinkFlag, type LinkInfo, type Report, type Result } from '../engine';
import type { Source } from './App';
import { CopyButton, Empty, ToneIcon } from './bits';
import { authTone, authWord, download, fileName, formatDate, formatSize, inertHtml, severityTone } from './lib';

function CheckRow({ name, meaning, check }: { name: string; meaning: string; check: AuthCheck & { policy?: string } }) {
  return (
    <li className="check-row">
      <ToneIcon tone={authTone(check.result)} size={22} />
      <div>
        <h3>{name}: {authWord[check.result].toLowerCase()}</h3>
        <p>{meaning}</p>
        <dl className="facts">
          {check.domain && <div><dt>Domain checked</dt><dd>{check.domain}</dd></div>}
          {check.aligned !== null && check.domain && <div><dt>Matches the sender shown</dt><dd>{check.aligned ? 'Yes' : 'No'}</dd></div>}
          {check.policy && <div><dt>Policy</dt><dd>{check.policy}</dd></div>}
          <div><dt>Basis</dt><dd>{check.detail}</dd></div>
        </dl>
      </div>
    </li>
  );
}

const signatureWord: Record<DkimSignature['signature'], string> = {
  valid: 'Genuine', invalid: 'Not genuine', 'not-checked': 'Needs live DNS', 'no-key': 'Key not published', unsupported: 'Unsupported', error: 'Could not be checked',
};
const bodyWord: Record<DkimSignature['bodyHash'], string> = { match: 'Unchanged since signing', mismatch: 'Changed since signing', unsupported: 'Unsupported', 'no-body': 'No body to check' };

export function SenderPanel({ report, onOptions }: { report: Report; onOptions: () => void }) {
  const a = report.authentication;
  return (
    <>
      <ul className="check-rows">
        <CheckRow name="DMARC" meaning="Does the address you see match the domain that was checked? This is the result that matters most." check={a.dmarc} />
        <CheckRow name="SPF" meaning="Was the sending server allowed to send for this domain?" check={a.spf} />
        <CheckRow name="DKIM" meaning="Did the domain sign the message, and is it unchanged?" check={a.dkim} />
      </ul>
      {!report.options.liveDns && <p className="note">These results were read from the message. <button type="button" className="link-button" onClick={onOptions}>Turn on live DNS</button> to verify them independently.</p>}
      {a.signatures.length > 0 && (
        <>
          <h3 className="panel-title">DKIM signatures</h3>
          <div className="scroll-x"><table>
            <thead><tr><th>Signed by</th><th>Signature</th><th>Body</th><th>Key</th></tr></thead>
            <tbody>{a.signatures.map((s, i) => (
              <tr key={i}><td>{s.domain}</td><td>{signatureWord[s.signature]}{s.expired ? ', expired' : ''}{s.note && <small>{s.note}</small>}</td><td>{bodyWord[s.bodyHash]}</td><td><code>{s.selector}</code><small>{s.algorithm}</small></td></tr>
            ))}</tbody>
          </table></div>
        </>
      )}
      <h3 className="panel-title">Addresses</h3>
      <dl className="facts wide">
        <div><dt>From</dt><dd>{report.from ? `${report.from.name} <${report.from.address}>` : 'Missing'}</dd></div>
        <div><dt>Replies go to</dt><dd>{report.replyTo.map((r) => r.address).join(', ') || 'Same as From'}</dd></div>
        <div><dt>Bounces go to</dt><dd>{report.returnPath || 'Not recorded'}</dd></div>
        <div><dt>Message ID</dt><dd>{report.messageId ?? 'Missing'}</dd></div>
      </dl>
    </>
  );
}

export function RoutePanel({ report }: { report: Report }) {
  const { hops } = report;
  if (!hops.length) return <Empty>There are no Received headers, so the route is unknown.</Empty>;
  const entry = entryHop(hops);
  const total = hops.reduce((sum, h) => sum + Math.max(0, h.delay ?? 0), 0);
  return (
    <>
      <p className="lede">{hops.length} {hops.length === 1 ? 'step' : 'steps'}, {formatDelay(total)} in total. Read from the top, where the message started. Only the steps recorded by your own mail servers can be fully trusted.</p>
      <ol className="route">
        {hops.map((h, i) => (
          <li key={h.index} className={h === entry ? 'entry' : ''}>
            {i > 0 && h.delay !== undefined && <p className={`leg${h.delay < -300 || h.delay > 21600 ? ' odd' : ''}`}><ArrowDown size={16} aria-hidden />{h.delay < 0 ? `${formatDelay(h.delay)} earlier than the step before` : formatDelay(h.delay)}</p>}
            <div className="stop">
              <p className="stop-name"><strong>{h.helo ?? 'Unnamed server'}</strong> to <strong>{h.by ?? 'unknown'}</strong></p>
              <dl className="facts">
                <div><dt>Connected from</dt><dd>{h.ip ? <>{h.ip}{h.ipKind === 'private' && ' (inside a private network)'}{h.ipKind === 'loopback' && ' (the same machine)'}</> : 'Not recorded'}</dd></div>
                {h.rdns && h.rdns !== h.helo && <div><dt>Real name of that address</dt><dd>{h.rdns}</dd></div>}
                <div><dt>Encryption</dt><dd className="with-icon">{h.encrypted ? <Lock size={16} aria-hidden /> : <LockOpen size={16} aria-hidden />}{h.encrypted ? 'Encrypted' : h.encrypted === false ? 'None recorded' : 'Not stated'}{h.protocol ? `, ${h.protocol.split(' ')[0]}` : ''}</dd></div>
                <div><dt>Time</dt><dd>{formatDate(h.date)}</dd></div>
              </dl>
              <details><summary>Original header</summary><pre>{h.raw}</pre></details>
            </div>
            {h === entry && i < hops.length - 1 && <p className="curtain"><span>Your mail system starts here</span></p>}
          </li>
        ))}
      </ol>
    </>
  );
}

const flagWord: Partial<Record<LinkInfo['flags'][number], string>> = {
  'text-mismatch': 'Text doesn’t match', 'ip-host': 'Bare IP address', punycode: 'Look-alike characters', userinfo: 'Hidden behind @', shortener: 'Short link',
  'script-url': 'Runs code', lookalike: 'Imitation', 'brand-subdomain': 'Dressed-up address', 'open-redirect': 'Forwards elsewhere', 'recipient-in-url': 'Has your address',
  'free-hosting': 'Free page host', download: 'File download', insecure: 'Not encrypted', qr: 'QR code', form: 'Form', wrapped: 'Unwrapped',
};

/** Common in ordinary mail, so they don't get the red box. */
const minorFlags = new Set<LinkFlag>(['wrapped', 'insecure', 'shortener', 'recipient-in-url', 'download']);

export function LinksPanel({ report }: { report: Report }) {
  const [only, setOnly] = useState(false);
  const flagged = report.links.filter((l) => l.flags.length);
  const list = [...(only ? flagged : report.links)].sort((a, b) => b.flags.length - a.flags.length);
  return (
    <>
      {!report.links.length ? <Empty>This {report.kind} has no links.</Empty> : (
        <>
          <div className="panel-tools">
            <label className="check inline"><input type="checkbox" checked={only} onChange={(e) => setOnly(e.target.checked)} /><span>Only links with something to check ({flagged.length})</span></label>
          </div>
          <ul className="cards">
            {list.map((l, i) => {
              const safe = defang(l.target);
              // Mark only the part that shows who owns the site. Anything before it can be made up.
              const host = defang(l.org);
              const hostEnd = l.host ? safe.indexOf(defang(l.host)) + defang(l.host).length : 0;
              const at = l.org ? safe.lastIndexOf(host, hostEnd - host.length) : -1;
              return (
                <li key={i} className="card">
                  <h3 className="link-owner">{l.org || 'Not a web address'}</h3>
                  <p className="muted">{l.text ? `Shown as “${l.text.slice(0, 200)}”` : 'Shown as a plain address'}{l.count > 1 && `, ${l.count} times`}</p>
                  <p className="link-target">{at < 0 ? safe : <>{safe.slice(0, at)}<mark>{host}</mark>{safe.slice(at + host.length)}</>}<CopyButton text={safe} label="Copy safe version of this link" /></p>
                  {l.flags.length > 0 && <ul className="chips">{l.flags.map((f) => <li key={f} className={minorFlags.has(f) ? 'minor' : ''}>{flagWord[f]}</li>)}</ul>}
                  {l.notes.map((n) => <p key={n} className="card-note">{n}</p>)}
                </li>
              );
            })}
          </ul>
        </>
      )}
      {report.remoteImages.length > 0 && (
        <details className="extra"><summary>{report.remoteImages.length} remote {report.remoteImages.length === 1 ? 'image' : 'images'} that would tell the sender you opened it</summary><ul className="plain-list">{report.remoteImages.map((u) => <li key={u}>{defang(u)}</li>)}</ul></details>
      )}
    </>
  );
}

export function AttachmentsPanel({ result, onSources }: { result: Result; onSources: (s: Source[]) => void }) {
  const { attachments } = result.report;
  if (!attachments.length) return <Empty>This email has no attachments.</Empty>;
  return (
    <ul className="cards">
      {attachments.map((a, i) => {
        const nested = result.attachedMessages.find((m) => m.label === a.name);
        return (
          <li key={i} className="card">
            <h3 className="with-icon"><ToneIcon tone={severityTone[a.severity]} size={22} /><bdi>{a.name}</bdi></h3>
            <p className="muted">{a.detectedType}, {formatSize(a.size)}{a.inline ? ', shown inside the message' : ''}</p>
            {a.notes.map((n) => <p key={n} className="card-note">{n}</p>)}
            {a.qr && <p className="card-note">The QR code says {defang(a.qr[0]!)}</p>}
            {!!a.entries?.length && <details><summary>{a.entries.length} {a.entries.length === 1 ? 'file' : 'files'} inside</summary><ul className="plain-list">{a.entries.map((e, n) => <li key={n}>{e}</li>)}</ul></details>}
            <p className="hash"><span>SHA-256</span><code>{a.sha256}</code><CopyButton text={a.sha256} label="Copy SHA-256" /></p>
            {nested && <button type="button" className="button" onClick={() => onSources([nested])}>Analyze this email</button>}
          </li>
        );
      })}
    </ul>
  );
}

export function OriginalPanel({ report }: { report: Report }) {
  const [view, setView] = useState<'safe' | 'text' | 'html'>(report.html ? 'safe' : 'text');
  const inert = useMemo(() => (report.html ? inertHtml(report.html) : ''), [report.html]);
  if (!report.text && !report.html) return <Empty>There’s no message body, only headers.</Empty>;
  const views = [['safe', 'Safe preview'], ['text', 'Text only'], ['html', 'HTML source']] as const;
  return (
    <>
      {report.html && (
        <div className="segments" role="group" aria-label="View">
          {views.map(([id, name]) => <button key={id} type="button" aria-pressed={view === id} onClick={() => setView(id)}>{name}</button>)}
        </div>
      )}
      {view === 'safe' && <><p className="lede">Links are dead, and scripts, forms and outside images are removed.</p><iframe title="Safe preview of the message" sandbox="" srcDoc={inert} className="preview" /></>}
      {view === 'text' && <pre className="body-text">{report.text || 'No readable text.'}</pre>}
      {view === 'html' && <pre className="body-text code">{report.html}</pre>}
    </>
  );
}

export function HeadersPanel({ report }: { report: Report }) {
  const [query, setQuery] = useState('');
  const q = query.trim().toLowerCase();
  const list = report.headers.filter((h) => !q || `${h.name}: ${h.value}`.toLowerCase().includes(q));
  return (
    <>
      <div className="panel-tools">
        <label className="field search">Search headers<input type="search" value={query} onChange={(e) => setQuery(e.target.value)} spellCheck={false} /></label>
        <CopyButton text={report.headers.map((h) => `${h.name}: ${h.value}`).join('\n')}>Copy all</CopyButton>
      </div>
      {list.length ? <dl className="headers">{list.map((h, i) => <div key={i}><dt>{h.name}</dt><dd>{h.value}</dd></div>)}</dl> : <Empty>No header contains “{query}”.</Empty>}
    </>
  );
}

export function ExportPanel({ report, all }: { report: Report; all: Report[] }) {
  const name = fileName(report.subject || report.label);
  return (
    <>
      <div className="row export-buttons">
        <CopyButton text={toMarkdown(report)}>Copy report</CopyButton>
        <button type="button" className="button" onClick={() => download(`${name}.md`, 'text/markdown', toMarkdown(report))}><Download size={18} aria-hidden />Markdown</button>
        <button type="button" className="button" onClick={() => download(`${name}.json`, 'application/json', toJson(report))}><Download size={18} aria-hidden />JSON</button>
        <button type="button" className="button" onClick={() => download('emails.csv', 'text/csv', `\ufeff${toCsv(all)}`)}><Download size={18} aria-hidden />{all.length > 1 ? `CSV of all ${all.length}` : 'CSV'}</button>
      </div>
      <div className="section-head"><h3 className="panel-title">Indicators</h3><CopyButton text={toIndicatorList(report)}>Copy indicators</CopyButton></div>
      <p className="muted">Links and addresses are broken on purpose, so nobody can click them by accident. The JSON file has the working versions.</p>
      {report.indicators.length ? (
        <div className="scroll-x"><table>
          <thead><tr><th>Type</th><th>Value</th><th>Seen in</th></tr></thead>
          <tbody>{report.indicators.map((i) => <tr key={`${i.type}${i.value}`}><td>{{ domain: 'Domain', ip: 'IP address', url: 'Link', email: 'Email', sha256: 'File hash' }[i.type]}</td><td><code>{i.type === 'sha256' ? i.value : defang(i.value)}</code></td><td>{i.context}</td></tr>)}</tbody>
        </table></div>
      ) : <Empty>Nothing worth listing.</Empty>}
    </>
  );
}
