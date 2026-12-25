import { Moon, Plus, SlidersHorizontal, Sun, X } from 'lucide-react';
import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { analyze, brandOwned, freeMail, verdictText, type AnalysisOptions, type Report, type Result } from '../engine';
import { decodeImage, loadOptions, saveOptions, verdictIcon, verdictTone } from './lib';
import { OptionsDialog } from './OptionsDialog';
import { ReportView } from './ReportView';
import { Start } from './Start';

export interface Source { label: string; data: Uint8Array | string }
interface Item extends Source { key: string; result?: Result; error?: string }
export interface Related { key: string; title: string; shared: string[] }

let counter = 0;

async function inspect(source: Source, options: AnalysisOptions): Promise<Pick<Item, 'result' | 'error'>> {
  try {
    return { result: await analyze(source, options, { decodeImage }) };
  } catch (error) {
    return { error: error instanceof Error ? error.message : 'This email could not be read.' };
  }
}

export const titleOf = (item: { label: string; report?: Report }) => item.report?.subject || item.label || 'Untitled email';

export function App() {
  const [items, setItems] = useState<Item[]>([]);
  const [active, setActive] = useState<string | null>(null);
  const [adding, setAdding] = useState(false);
  const [options, setOptions] = useState(loadOptions);
  const [configuring, setConfiguring] = useState(false);
  const [busy, setBusy] = useState(0);
  const [dragging, setDragging] = useState(false);
  const [dark, setDark] = useState(() => matchMedia('(prefers-color-scheme: dark)').matches);
  const main = useRef<HTMLDivElement>(null);
  const latest = useRef(options);
  latest.current = options;

  useEffect(() => { document.documentElement.style.colorScheme = dark ? 'dark' : 'light'; }, [dark]);

  // On a phone the queue scrolls sideways, so keep the open email in view.
  useEffect(() => { document.querySelector('.queue li.current')?.scrollIntoView({ block: 'nearest', inline: 'nearest' }); }, [active, adding]);

  const addSources = useCallback(async (sources: Source[]) => {
    if (!sources.length) return;
    setBusy((n) => n + 1);
    const added = await Promise.all(sources.map(async (s): Promise<Item> => ({ ...s, key: `m${++counter}`, ...(await inspect(s, latest.current)) })));
    setBusy((n) => n - 1);
    setItems((old) => [...old, ...added]);
    setActive(added[0]!.key);
    setAdding(false);
    scrollTo({ top: 0 });
    requestAnimationFrame(() => main.current?.focus({ preventScroll: true }));
  }, []);

  const addFiles = useCallback(async (files: FileList | File[]) => {
    const sources = await Promise.all([...files].slice(0, 200).map(async (f): Promise<Source> =>
      ({ label: f.name, data: f.size > 50_000_000 ? '' : new Uint8Array(await f.arrayBuffer()) })));
    await addSources(sources);
  }, [addSources]);

  useEffect(() => {
    let depth = 0;
    const hasFiles = (e: DragEvent) => e.dataTransfer?.types.includes('Files');
    const enter = (e: DragEvent) => { if (hasFiles(e)) { depth++; setDragging(true); } };
    const leave = (e: DragEvent) => { if (hasFiles(e) && --depth <= 0) { depth = 0; setDragging(false); } };
    const over = (e: DragEvent) => { if (hasFiles(e)) e.preventDefault(); };
    const drop = (e: DragEvent) => {
      if (!hasFiles(e)) return;
      e.preventDefault(); depth = 0; setDragging(false);
      if (e.dataTransfer?.files.length) void addFiles(e.dataTransfer.files);
    };
    const paste = (e: ClipboardEvent) => {
      if ((e.target as HTMLElement | null)?.closest?.('input, textarea, dialog')) return;
      const text = e.clipboardData?.getData('text/plain') ?? '';
      if (/^[\w-]+:\s/m.test(text) && /^(?:from|received|subject|return-path):/im.test(text)) void addSources([{ label: '', data: text }]);
    };
    const events = { dragenter: enter, dragleave: leave, dragover: over, drop, paste } as Record<string, (e: never) => void>;
    for (const [name, fn] of Object.entries(events)) addEventListener(name, fn as unknown as EventListener);
    return () => { for (const [name, fn] of Object.entries(events)) removeEventListener(name, fn as unknown as EventListener); };
  }, [addFiles, addSources]);

  const apply = async (next: AnalysisOptions) => {
    setOptions(next); saveOptions(next); setConfiguring(false);
    setBusy((n) => n + 1);
    const updated = new Map(await Promise.all(items.map(async (i) => [i.key, await inspect(i, next)] as const)));
    setBusy((n) => n - 1);
    setItems((old) => old.map((i) => ({ ...i, ...(updated.get(i.key) ?? {}) })));
  };

  const remove = (key: string) => {
    const at = items.findIndex((i) => i.key === key);
    const rest = items.filter((i) => i.key !== key);
    setItems(rest);
    if (active === key) setActive(rest[Math.min(at, rest.length - 1)]?.key ?? null);
  };

  const current = items.find((i) => i.key === active);
  const reports = useMemo(() => items.flatMap((i) => (i.result ? [i.result.report] : [])), [items]);

  /** Other open emails that share a sender, server, link or file with this one. */
  const related = useMemo((): Related[] => {
    const mine = current?.result?.report;
    if (!mine) return [];
    const telling = (r: Report) => new Set(r.indicators
      .filter((i) => i.type !== 'email' ? !(i.type === 'domain' && (brandOwned(i.value) || freeMail.has(i.value))) : true).map((i) => i.value));
    const own = telling(mine);
    return items.flatMap((i) => {
      const other = i.result?.report;
      if (!other || i.key === current!.key || other.id === mine.id) return [];
      const shared = [...telling(other)].filter((v) => own.has(v));
      return shared.length ? [{ key: i.key, title: titleOf({ label: i.label, report: other }), shared }] : [];
    });
  }, [items, current]);

  const starting = adding || !items.length;
  return (
    <div className="app">
      <header className="topbar">
        <button type="button" className="wordmark" onClick={() => items.length && setAdding(true)}>
          <img src="./icon.svg" alt="" width="28" height="28" /><span>Email Inspector</span>
        </button>
        <div className="topbar-actions">
          {items.length > 0 && !adding && <button type="button" className="button" onClick={() => setAdding(true)}><Plus size={18} aria-hidden /><span>Add email</span></button>}
          {adding && items.length > 0 && <button type="button" className="button" onClick={() => setAdding(false)}><span>Back to results</span></button>}
          <button type="button" className="button" onClick={() => setConfiguring(true)} aria-label="Options"><SlidersHorizontal size={18} aria-hidden /><span className="wide-only">Options</span></button>
          <button type="button" className="icon-button" onClick={() => setDark(!dark)} aria-label={dark ? 'Use light theme' : 'Use dark theme'}>{dark ? <Sun size={20} aria-hidden /> : <Moon size={20} aria-hidden />}</button>
        </div>
      </header>
      <div className={`progress${busy ? ' on' : ''}`} role="status">{busy ? <span className="sr-only">Inspecting</span> : null}</div>

      {starting ? <Start onFiles={(f) => void addFiles(f)} onSources={(s) => void addSources(s)} busy={busy > 0} /> : (
        <div className={`workspace${items.length > 1 ? ' with-queue' : ''}`}>
          {items.length > 1 && (
            <nav className="queue" aria-label="Open emails">
              <h2>{items.length} emails</h2>
              <ul>
                {items.map((i) => {
                  const verdict = i.result?.report.verdict ?? 'unknown';
                  const Icon = verdictIcon[verdict];
                  return (
                    <li key={i.key} className={i.key === active ? 'current' : ''}>
                      <button type="button" className="queue-item" onClick={() => { setActive(i.key); scrollTo({ top: 0 }); }} aria-current={i.key === active || undefined}>
                        <Icon size={20} className={`tone-icon tone-${verdictTone[verdict]}`} aria-hidden />
                        <span className="queue-text"><strong>{titleOf({ label: i.label, report: i.result?.report })}</strong><span>{i.error ? 'Couldn’t be read' : verdictText[verdict].label}</span></span>
                      </button>
                      <button type="button" className="icon-button" onClick={() => remove(i.key)} aria-label={`Close ${titleOf({ label: i.label, report: i.result?.report })}`}><X size={16} aria-hidden /></button>
                    </li>
                  );
                })}
              </ul>
            </nav>
          )}
          <main ref={main} tabIndex={-1} className="report-area">
            {current?.result && <ReportView key={current.key} result={current.result} all={reports} related={related} onOpen={(k) => { setActive(k); scrollTo({ top: 0 }); }} onSources={(s) => void addSources(s)} onOptions={() => setConfiguring(true)} />}
            {current?.error && (
              <div className="problem" role="alert">
                <h1>This email can’t be read</h1>
                <p>{current.error}</p>
                <button type="button" className="button primary" onClick={() => { remove(current.key); setAdding(true); }}>Try another</button>
              </div>
            )}
          </main>
        </div>
      )}
      {dragging && <div className="drop-overlay"><p>Drop to inspect</p></div>}
      {configuring && <OptionsDialog options={options} onClose={() => setConfiguring(false)} onApply={(o) => void apply(o)} />}
    </div>
  );
}
