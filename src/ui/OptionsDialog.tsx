import { X } from 'lucide-react';
import { useEffect, useRef, useState } from 'react';
import { defaultOptions, thresholds, type AnalysisOptions, type Sensitivity } from '../engine';

const levels: { value: Sensitivity; name: string; note: string }[] = [
  { value: 'relaxed', name: 'Relaxed', note: 'Fewer false alarms' },
  { value: 'balanced', name: 'Balanced', note: 'Right for most mail' },
  { value: 'strict', name: 'Strict', note: 'Flags small signs too' },
];
const lines = (text: string) => text.split(/[\n,]/).map((t) => t.trim()).filter(Boolean);

export function OptionsDialog({ options, onClose, onApply }: { options: AnalysisOptions; onClose: () => void; onApply: (o: AnalysisOptions) => void }) {
  const dialog = useRef<HTMLDialogElement>(null);
  const [draft, setDraft] = useState(options);
  const [domains, setDomains] = useState(options.ownDomains.join('\n'));
  const [names, setNames] = useState(options.protectedNames.join('\n'));
  useEffect(() => { const d = dialog.current!; if (!d.open) d.showModal(); }, []);
  const set = (change: Partial<AnalysisOptions>) => setDraft((d) => ({ ...d, ...change }));
  return (
    <dialog ref={dialog} className="options" aria-labelledby="options-title" onClose={onClose} onClick={(e) => { if (e.target === dialog.current) dialog.current?.close(); }}>
      <form onSubmit={(e) => { e.preventDefault(); onApply({ ...draft, ownDomains: lines(domains), protectedNames: lines(names) }); }}>
        <header>
          <h2 id="options-title">Options</h2>
          <button type="button" className="icon-button" aria-label="Close" onClick={() => dialog.current?.close()}><X size={20} aria-hidden /></button>
        </header>

        <fieldset>
          <legend>Sensitivity</legend>
          <div className="choices">
            {levels.map((l) => (
              <label key={l.value} className="choice">
                <input type="radio" name="sensitivity" checked={draft.sensitivity === l.value} onChange={() => set({ sensitivity: l.value })} />
                <span><strong>{l.name}</strong><span>{l.note}. Suspicious from {thresholds[l.value].suspicious}.</span></span>
              </label>
            ))}
          </div>
        </fieldset>

        <fieldset>
          <legend>Live DNS checks</legend>
          <label className="check">
            <input type="checkbox" checked={draft.liveDns} onChange={(e) => set({ liveDns: e.target.checked })} />
            <span><strong>Verify the sender against DNS now</strong><span>Checks signatures itself instead of relying on results in the message. The DNS provider sees the domain names being checked, but never the email.</span></span>
          </label>
          {draft.liveDns && (
            <label className="field">DNS provider
              <select value={draft.dnsProvider} onChange={(e) => set({ dnsProvider: e.target.value as AnalysisOptions['dnsProvider'] })}>
                <option value="cloudflare">Cloudflare</option><option value="google">Google</option>
              </select>
            </label>
          )}
        </fieldset>

        <fieldset>
          <legend>Your organisation</legend>
          <label className="field">Your domains, one per line
            <textarea rows={2} value={domains} onChange={(e) => setDomains(e.target.value)} placeholder="example.com" spellCheck={false} />
            <small>Catches forged and look-alike versions of them.</small>
          </label>
          <label className="field">People likely to be impersonated, one per line
            <textarea rows={2} value={names} onChange={(e) => setNames(e.target.value)} placeholder="Full name" spellCheck={false} />
            <small>Flags their name on any outside address.</small>
          </label>
          <label className="field">Your mail server’s name
            <input type="text" value={draft.trustedServer} onChange={(e) => set({ trustedServer: e.target.value })} placeholder="mx.example.com" spellCheck={false} />
            <small>The first word after Authentication-Results in your mail. Leave empty to detect it.</small>
          </label>
        </fieldset>

        <footer>
          <button type="submit" className="button primary">Apply</button>
          <button type="button" className="button" onClick={() => { setDraft(defaultOptions); setDomains(''); setNames(''); }}>Reset to defaults</button>
        </footer>
      </form>
    </dialog>
  );
}
