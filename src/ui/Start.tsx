import { ClipboardPaste, MailOpen, Upload } from 'lucide-react';
import { useRef, useState } from 'react';
import malware from '../../samples/invoice-malware.eml?raw';
import payment from '../../samples/payment-change.eml?raw';
import receipt from '../../samples/real-receipt.eml?raw';
import phish from '../../samples/sign-in-phish.eml?raw';
import type { Source } from './App';

const samples: { title: string; note: string; label: string; text: string }[] = [
  { title: 'Fake sign-in alert', note: 'Phishing', label: 'Sample: fake sign-in alert', text: phish },
  { title: 'Urgent supplier payment', note: 'Passes every sender check', label: 'Sample: urgent supplier payment', text: payment },
  { title: 'Unpaid invoice', note: 'Malware in a ZIP file', label: 'Sample: unpaid invoice', text: malware },
  { title: 'Bookshop delivery update', note: 'Genuine', label: 'Sample: bookshop delivery update', text: receipt },
];

export function Start({ onFiles, onSources, busy }: { onFiles: (files: FileList | File[]) => void; onSources: (s: Source[]) => void; busy: boolean }) {
  const picker = useRef<HTMLInputElement>(null);
  const [pasting, setPasting] = useState(false);
  const [text, setText] = useState('');
  return (
    <main className="start">
      <div className="start-intro">
        <h1>Is this email what it says it is?</h1>
        <p>Drop in a message to see who really sent it, where its links lead, and what gives it away.</p>
      </div>

      <div className="dropzone">
        <svg className="dropzone-flap" viewBox="0 0 600 150" preserveAspectRatio="none" aria-hidden="true"><path d="M0 0 300 146 600 0" /></svg>
        <div className="dropzone-body">
          {pasting ? (
            <form className="paste" onSubmit={(e) => { e.preventDefault(); if (text.trim()) onSources([{ label: '', data: text }]); }}>
              <label htmlFor="source">Full original message, or only its headers</label>
              <textarea id="source" value={text} onChange={(e) => setText(e.target.value)} rows={9} spellCheck={false} autoFocus placeholder={'Received: from …\nFrom: …\nSubject: …'} />
              <div className="row">
                <button type="submit" className="button primary" disabled={!text.trim() || busy}>Inspect email</button>
                <button type="button" className="button" onClick={() => setPasting(false)}>Cancel</button>
              </div>
            </form>
          ) : (
            <>
              <MailOpen size={40} strokeWidth={1.5} aria-hidden />
              <p className="dropzone-title">Drop .eml files here</p>
              <div className="row">
                <button type="button" className="button primary" onClick={() => picker.current?.click()} disabled={busy}><Upload size={18} aria-hidden />Choose files</button>
                <button type="button" className="button" onClick={() => setPasting(true)}><ClipboardPaste size={18} aria-hidden />Paste a message</button>
              </div>
              <p className="muted">Emails are read inside this tab. They’re never uploaded or saved.</p>
            </>
          )}
          <input ref={picker} type="file" accept=".eml,.txt,message/rfc822" multiple hidden onChange={(e) => { if (e.target.files?.length) onFiles(e.target.files); e.target.value = ''; }} />
        </div>
      </div>

      <section className="samples" aria-labelledby="samples-title">
        <div className="samples-head">
          <h2 id="samples-title">Try a made-up example</h2>
          <button type="button" className="link-button" onClick={() => onSources(samples.map((s) => ({ label: s.label, data: s.text })))}>Open all four</button>
        </div>
        <ul>
          {samples.map((s) => (
            <li key={s.title}>
              <button type="button" onClick={() => onSources([{ label: s.label, data: s.text }])}>
                <strong>{s.title}</strong><span>{s.note}</span>
              </button>
            </li>
          ))}
        </ul>
      </section>

      <section className="howto" aria-labelledby="howto-title">
        <h2 id="howto-title">Getting the original message</h2>
        <p>Forwarding an email strips out most of the evidence. Save the original instead.</p>
        <dl>
          <div><dt>Gmail</dt><dd>Open the message, select the three dots, then <b>Download message</b>.</dd></div>
          <div><dt>Outlook on the web</dt><dd>Open the message, select the three dots, then <b>Save</b> and <b>Download as EML</b>.</dd></div>
          <div><dt>Apple Mail</dt><dd>Select the message, then <b>File</b>, <b>Save As</b> and <b>Raw Message Source</b>.</dd></div>
          <div><dt>Thunderbird</dt><dd>Select the message, then <b>File</b>, <b>Save As</b> and <b>File</b>.</dd></div>
        </dl>
      </section>
    </main>
  );
}
