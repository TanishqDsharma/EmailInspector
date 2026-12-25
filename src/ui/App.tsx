import { Moon, Plus, SlidersHorizontal, Sun, X } from 'lucide-react';
import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState, useSyncExternalStore, type ReactNode } from 'react';
import { analyze, brandOwned, freeMail, looksLikeEmail, verdictText, type AnalysisOptions, type Kind, type Report, type Result } from '../engine';
import { Gradients, Parcel } from './art';
import { Home } from './Home';
import { Intake } from './Intake';
import { decodeImage, loadDark, loadOptions, saveDark, saveOptions } from './lib';
import { OptionsDialog } from './OptionsDialog';
import { ReportView } from './ReportView';

export interface Source { label: string; data: Uint8Array | string; kind?: Kind }
interface Item extends Source { key: string; result?: Result; error?: string }
export interface Related { key: string; title: string; shared: string[] }

let counter = 0;

/** The page is kept in the address, so Back, Forward and bookmarks work on any static host. */
type Page = 'home' | 'analyze';
const readPage = (): Page => (location.hash === '#analyze' ? 'analyze' : 'home');
const watchPage = (changed: () => void) => { addEventListener('hashchange', changed); return () => removeEventListener('hashchange', changed); };

async function inspect(source: Source, options: AnalysisOptions): Promise<Pick<Item, 'result' | 'error'>> {
  try {
    return { result: await analyze(source, options, { decodeImage }) };
  } catch (error) {
    return { error: error instanceof Error ? error.message : 'This email could not be read.' };
  }
}

export const titleOf = (item: { label: string; report?: Report }) => item.report?.subject || item.label || item.report?.label || 'Untitled email';

export function App() {
  const page = useSyncExternalStore(watchPage, readPage);
  const view = useRef<Page | 'results'>(page);
  const [draft, setDraft] = useState('');
  const [items, setItems] = useState<Item[]>([]);
  const [active, setActive] = useState<string | null>(null);
  const [adding, setAdding] = useState(false);
  const [options, setOptions] = useState(loadOptions);
  const [configuring, setConfiguring] = useState(false);
  const [busy, setBusy] = useState(0);
  const [dragging, setDragging] = useState(false);
  const [dark, setDark] = useState(loadDark);
  const main = useRef<HTMLDivElement>(null);
  const latest = useRef(options);
  latest.current = options;

  useEffect(() => {
    document.title = page === 'analyze' ? 'Analyze, Email Inspector' : 'Email Inspector';
    scrollTo({ top: 0 });
  }, [page]);
  useLayoutEffect(() => { document.documentElement.dataset.theme = dark ? 'dark' : 'light'; }, [dark]);

  // On a phone the queue scrolls sideways, so keep the open email in view.
  useEffect(() => { document.querySelector('.belt li.current')?.scrollIntoView({ block: 'nearest', inline: 'nearest' }); }, [active, adding, page]);

  const addSources = useCallback(async (sources: Source[]) => {
    if (!sources.length) return;
    setBusy((n) => n + 1);
    const added = await Promise.all(sources.map(async (s): Promise<Item> => ({ ...s, key: `m${++counter}`, ...(await inspect(s, latest.current)) })));
    setBusy((n) => n - 1);
    setItems((old) => [...old, ...added]);
    setActive(added[0]!.key);
    setAdding(false);
    if (readPage() !== 'analyze') location.hash = 'analyze';
    scrollTo({ top: 0 });
    requestAnimationFrame(() => main.current?.focus({ preventScroll: true }));
  }, []);

  const addFiles = useCallback(async (files: FileList | File[]) => {
    const sources = await Promise.all([...files].slice(0, 200).map(async (f): Promise<Source> => {
      const data = f.size > 50_000_000 ? '' : new Uint8Array(await f.arrayBuffer());
      const bare = /\.txt$/i.test(f.name) && data && !looksLikeEmail(new TextDecoder().decode(data.subarray(0, 40_000)));
      return { label: f.name, data, kind: bare ? 'message' : 'email' };
    }));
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
      if (looksLikeEmail(text)) void addSources([{ label: '', data: text }]);
      else if (text.trim() && view.current !== 'results') { setDraft(text); location.hash = 'analyze'; }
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

  const open = (key: string) => { setActive(key); setAdding(false); scrollTo({ top: 0 }); };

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

  const intake = page === 'analyze' && (adding || !items.length);
  view.current = page === 'analyze' && !intake ? 'results' : page;
  const tab = (id: Page, name: string, extra?: ReactNode) => <a href={`#${id}`} aria-current={page === id ? 'page' : undefined}>{name}{extra}</a>;
  return (
    <div className="app">
      <Gradients />
      <header className="topbar">
        <a className="wordmark" href="#home" aria-label="Email Inspector, home"><Parcel verdict="dangerous" /><span>Email Inspector</span></a>
        <nav className="pages" aria-label="Pages">
          {tab('home', 'Home')}
          {tab('analyze', 'Analyze', items.length > 0 && <span className="count">{items.length}<span className="sr-only"> open</span></span>)}
        </nav>
        <div className="topbar-actions">
          <button type="button" className="button" onClick={() => setConfiguring(true)} aria-label="Options"><SlidersHorizontal size={20} aria-hidden /><span className="wide-only">Options</span></button>
          <button type="button" className="icon-button" onClick={() => { setDark(!dark); saveDark(!dark); }} aria-label={dark ? 'Use light theme' : 'Use dark theme'}>{dark ? <Sun size={22} aria-hidden /> : <Moon size={22} aria-hidden />}</button>
        </div>
      </header>
      <p className="sr-only" role="status">{busy ? 'Analyzing' : ''}</p>

      {page === 'home' && <Home onSources={(s) => void addSources(s)} busy={busy > 0} />}
      {page === 'analyze' && items.length > 0 && (
        <nav className={`belt${busy ? ' moving' : ''}`} aria-label="Open emails and messages">
          <ul>
            {items.map((i) => {
              const report = i.result?.report;
              const title = titleOf({ label: i.label, report });
              const here = !adding && i.key === active;
              return (
                <li key={i.key} className={here ? 'current' : ''}>
                  <button type="button" className="on-belt" onClick={() => open(i.key)} aria-current={here || undefined}>
                    <Parcel verdict={report?.verdict ?? 'unread'} /><span><strong>{title}</strong><span>{report ? verdictText[report.verdict].label : 'Couldn’t be read'}</span></span>
                  </button>
                  <button type="button" className="icon-button" onClick={() => remove(i.key)} aria-label={`Close ${title}`}><X size={18} aria-hidden /></button>
                </li>
              );
            })}
          </ul>
          <div className={`belt-add${adding ? ' current' : ''}`}><button type="button" className="on-belt" onClick={() => { setAdding(true); scrollTo({ top: 0 }); }} aria-label="Add another" aria-current={adding || undefined}><Plus size={24} aria-hidden /><strong className="wide-only">Add another</strong></button></div>
        </nav>
      )}
      {intake && <Intake onFiles={(f) => void addFiles(f)} onSources={(list) => { setDraft(''); void addSources(list); }} busy={busy > 0} dragging={dragging} draft={draft} onDraft={setDraft} />}
      {page === 'analyze' && !intake && (
          <main ref={main} tabIndex={-1} className="report-area">
            {current?.result && <ReportView key={current.key} result={current.result} all={reports} related={related} onOpen={open} onSources={(s) => void addSources(s)} onOptions={() => setConfiguring(true)} />}
            {current?.error && (
              <div className="problem" role="alert">
                <h1>This {current.kind ?? 'email'} can’t be read</h1>
                <p>{current.error}</p>
                <button type="button" className="button primary" onClick={() => { remove(current.key); setAdding(true); }}>Try another</button>
              </div>
            )}
          </main>
      )}
      {dragging && !intake && <div className="drop-overlay"><p>Drop it anywhere</p></div>}
      {configuring && <OptionsDialog options={options} onClose={() => setConfiguring(false)} onApply={(o) => void apply(o)} />}
    </div>
  );
}
