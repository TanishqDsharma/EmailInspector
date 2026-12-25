import { ScanLine, Upload } from 'lucide-react';
import { useId, useRef, useState } from 'react';
import { looksLikeEmail, type Kind } from '../engine';
import type { Source } from './App';
import { Parcel } from './art';

const modes: Record<Kind, { name: string; hint: string; placeholder: string }> = {
  email: {
    name: 'Full email', placeholder: 'Received: from …\nFrom: …\nSubject: …',
    hint: 'Paste the original with its headers, or only the headers. They show who really sent it.',
  },
  message: {
    name: 'Just a message', placeholder: 'Your parcel is on hold. Pay the fee at …',
    hint: 'Paste a text, a chat or the words of an email. Its wording and links are checked, but not who sent it.',
  },
};

/** Where emails and messages go in. The draft lives in the app so switching tabs doesn't lose it. */
export function Intake({ onFiles, onSources, busy, dragging, draft, onDraft }: {
  onFiles: (files: FileList) => void; onSources: (s: Source[]) => void; busy: boolean; dragging: boolean; draft: string; onDraft: (text: string) => void;
}) {
  const picker = useRef<HTMLInputElement>(null);
  const hint = useId();
  // Follows what was pasted until someone chooses for themselves.
  const [choice, setChoice] = useState<Kind | null>(null);
  const filled = !!draft.trim();
  const isEmail = filled && looksLikeEmail(draft);
  const kind: Kind = choice ?? (filled && !isEmail ? 'message' : 'email');
  const mismatch = filled && kind === 'email' && !isEmail;
  return (
    <main className="intake">
      <h1 className="headline">Analyze an email or message</h1>
      <div className="intake-ways">
        <section className={`mouth${dragging ? ' open' : ''}`} aria-labelledby="upload-title">
          <div className="mouth-strips" aria-hidden="true">{Array.from({ length: 11 }, (_, i) => <i key={i} style={{ '--i': i } as React.CSSProperties} />)}</div>
          <Parcel />
          <div className="mouth-text">
            <h2 id="upload-title">{dragging ? 'Drop it here' : 'Upload emails'}</h2>
            <p>Drop .eml files here, one or a whole batch.</p>
            <button type="button" className="button primary" onClick={() => picker.current?.click()} disabled={busy}><Upload size={20} aria-hidden />Choose files</button>
          </div>
          <input ref={picker} type="file" accept=".eml,.txt,message/rfc822" multiple hidden onChange={(e) => { if (e.target.files?.length) onFiles(e.target.files); e.target.value = ''; }} />
        </section>

        <form className="paste" onSubmit={(e) => { e.preventDefault(); if (filled) onSources([{ label: '', data: draft, kind }]); }}>
          <h2><label htmlFor="source">Paste an email or message</label></h2>
          <div className="segments" role="group" aria-label="What are you pasting?">
            {(Object.keys(modes) as Kind[]).map((k) => <button key={k} type="button" aria-pressed={kind === k} onClick={() => setChoice(k)}>{modes[k].name}</button>)}
          </div>
          <textarea id="source" className={kind} value={draft} onChange={(e) => { onDraft(e.target.value); if (!e.target.value.trim()) setChoice(null); }} rows={8} spellCheck={false} placeholder={modes[kind].placeholder} aria-describedby={hint} />
          <p id={hint} className="paste-hint" aria-live="polite">{mismatch ? 'There are no email headers in this text. Choose “Just a message” to check its wording and links.' : modes[kind].hint}</p>
          <button type="submit" className="button primary" disabled={!filled || mismatch || busy}><ScanLine size={20} aria-hidden />Analyze</button>
        </form>
      </div>
      <p className="intake-note">Everything is read inside this tab. Nothing is uploaded.</p>

      <section className="howto" aria-labelledby="howto-title">
        <h2 id="howto-title">How to save an email as a file</h2>
        <p>Forwarding strips out most of the evidence, so save the original instead.</p>
        <dl>
          <div><dt>Gmail</dt><dd>Open it, select the three dots, then Download message.</dd></div>
          <div><dt>Outlook on the web</dt><dd>Open it, select the three dots, then Save and Download as EML.</dd></div>
          <div><dt>Apple Mail</dt><dd>Select it, then File, Save As and Raw Message Source.</dd></div>
          <div><dt>Thunderbird</dt><dd>Select it, then File, Save As and File.</dd></div>
        </dl>
      </section>
    </main>
  );
}
