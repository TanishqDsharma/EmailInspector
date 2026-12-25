import { flushSync } from 'react-dom';
import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState, type KeyboardEvent } from 'react';
import { limitsFor, verdictText, type Category, type Finding, type Report, type Result } from '../engine';
import type { Related, Source } from './App';
import { ToneIcon } from './bits';
import { Letter } from './Letter';
import { severityName, severityTone, verdictTone } from './lib';
import { AttachmentsPanel, ExportPanel, HeadersPanel, LinksPanel, OriginalPanel, RoutePanel, SenderPanel } from './panels';
import { markRegions, regionsOf } from './regions';
import { ScanStage } from './ScanStage';

const categoryName: Record<Category, string> = {
  identity: 'Identity', links: 'Links', attachments: 'Files', content: 'Wording', authentication: 'Sender checks', route: 'Route',
};

/** The page's own color scale, cool to hot, with this score on it. */
function Wedge({ report }: { report: Report }) {
  const limit = limitsFor(report.options.sensitivity, report.kind);
  return (
    <div className="wedge" role="img" aria-label={`Risk ${report.score} of 100. Suspicious from ${limit.suspicious}, malicious from ${limit.dangerous}.`}>
      <div className="wedge-bar">
        <b style={{ left: `${report.score}%` }} className={report.score > 92 ? 'at-end' : report.score < 4 ? 'at-start' : ''}><span>{report.score}</span></b>
      </div>
      <div className={`wedge-marks${limit.dangerous - limit.suspicious < 28 ? ' tight' : ''}`}><span style={{ left: `${limit.suspicious}%` }}>Suspicious</span><span style={{ left: `${limit.dangerous}%` }}>Malicious</span></div>
    </div>
  );
}

function Reason({ finding: f, open, noun, onToggle, onShow }: { finding: Finding; open: boolean; noun: string; onToggle: () => void; onShow: () => void }) {
  return (
    <li className={`reason tone-${severityTone[f.severity]}${open ? ' open' : ''}`} data-finding={f.id}>
      <h3>
        <button type="button" aria-expanded={open} onClick={onToggle}>
          <ToneIcon tone={severityTone[f.severity]} label={severityName[f.severity]} size={24} />
          <span>{f.title}</span>
        </button>
      </h3>
      {open && (
        <div className="reason-body">
          <p>{f.detail}</p>
          {!!f.evidence?.length && <ul className="evidence">{f.evidence.map((e, i) => <li key={i}>{e}</li>)}</ul>}
          {f.technique && <p className="technique">MITRE ATT&amp;CK {f.technique.id}, {f.technique.name}</p>}
          <button type="button" className="link-button show-in" onClick={onShow}>Show in the {noun}</button>
        </div>
      )}
    </li>
  );
}

export function ReportView({ result, all, related, onOpen, onSources, onOptions }: {
  result: Result; all: Report[]; related: Related[]; onOpen: (key: string) => void; onSources: (s: Source[]) => void; onOptions: () => void;
}) {
  const { report } = result;
  const [scan, setScan] = useState(100);
  const [active, setActive] = useState<string | null>(report.findings[0]?.id ?? null);
  const [picked, setPicked] = useState<Category | null>(null);
  const [expanded, setExpanded] = useState(false);
  const noun = report.kind;
  const [tab, setTab] = useState(noun === 'message' ? 'links' : 'sender');
  const inspect = useRef<HTMLElement>(null);
  const [tall, setTall] = useState(false);
  const [unfolded, setUnfolded] = useState(false);
  const folded = tall && !unfolded;
  const line = useRef<SVGPathElement>(null);
  const tablist = useRef<HTMLDivElement>(null);

  const marks = useMemo(() => markRegions(report), [report]);
  const current = report.findings.find((f) => f.id === active);
  const regions = useMemo(() => (current ? regionsOf(current, report) : []), [current, report]);
  const shown = report.findings.filter((f) => !picked || f.category === picked);
  const visible = expanded || picked || shown.length <= 7 ? shown : shown.slice(0, 6);

  useEffect(() => { const t = setTimeout(() => setScan(0), 250); return () => clearTimeout(t); }, []);

  const target = useCallback(() => {
    for (const id of regions) {
      const el = inspect.current?.querySelector<HTMLElement>(`.xray [data-region="${id}"]`);
      if (el) return el;
    }
    return null;
  }, [regions]);

  /** Runs the wire from the open reason to its place in the email, while both are on screen. */
  const draw = useCallback(() => {
    const path = line.current;
    const root = inspect.current;
    if (!path || !root) return;
    const to = target();
    const from = root.querySelector<HTMLElement>('.reason.open h3');
    const monitor = root.querySelector<HTMLElement>('.monitor-screen');
    path.setAttribute('d', '');
    if (!to || !from || !monitor || getComputedStyle(path.ownerSVGElement!).display === 'none') return;
    const o = root.getBoundingClientRect();
    const a = from.getBoundingClientRect();
    const b = to.getClientRects()[0] ?? to.getBoundingClientRect();
    const m = monitor.getBoundingClientRect();
    // Runs under the first line, along the foot of the box, so it never crosses out the words beside it.
    const y = b.bottom + 2;
    if (y < m.top + 4 || y > m.bottom - 4) return;
    const x1 = a.left - o.left, y1 = a.top + 28 - o.top, x2 = b.left - o.left, y2 = y - o.top;
    const bend = Math.max(28, (x1 - (m.right - o.left)) / 2);
    const x = x1 - bend, r = Math.min(16, bend / 2, Math.abs(y2 - y1) / 2), dir = Math.sign(y2 - y1);
    path.setAttribute('d', `M${x1} ${y1}H${x + r}Q${x} ${y1} ${x} ${y1 + dir * r}V${y2 - dir * r}Q${x} ${y2} ${x - r} ${y2}H${x2}`);
  }, [target]);

  useLayoutEffect(() => {
    let frame = 0;
    const queue = () => { cancelAnimationFrame(frame); frame = requestAnimationFrame(draw); };
    queue();
    addEventListener('scroll', queue, { capture: true, passive: true });
    const watch = new ResizeObserver(queue);
    if (inspect.current) watch.observe(inspect.current);
    void document.fonts?.ready.then(queue);
    return () => { cancelAnimationFrame(frame); removeEventListener('scroll', queue, { capture: true }); watch.disconnect(); };
  }, [draw, visible.length, folded]);

  // The email scrolls with the page. Only a very long one is folded, so the details below stay in reach.
  useEffect(() => {
    const stage = inspect.current?.querySelector('.monitor .scan-stage');
    if (!stage) return;
    const watch = new ResizeObserver(() => setTall(stage.scrollHeight > 1500));
    watch.observe(stage);
    return () => watch.disconnect();
  }, []);
  /** Opens the fold when something under it is wanted. */
  const unfoldFor = (el: Element | null) => {
    const screen = inspect.current?.querySelector('.monitor-screen');
    if (folded && el && screen && el.getBoundingClientRect().bottom > screen.getBoundingClientRect().bottom - 90) flushSync(() => setUnfolded(true));
  };

  const pickFromLetter = (id: string) => {
    setPicked(null);
    setActive(id);
    if (report.findings.findIndex((f) => f.id === id) >= 6) setExpanded(true);
    requestAnimationFrame(() => inspect.current?.querySelector(`[data-finding="${id}"]`)?.scrollIntoView({ block: 'nearest', behavior: 'smooth' }));
  };
  const showInLetter = () => {
    setScan(0);
    const el = target();
    unfoldFor(el);
    (el ?? inspect.current?.querySelector('.monitor'))?.scrollIntoView({ block: 'center', behavior: 'smooth' });
  };

  const flagged = report.links.some((l) => l.flags.some((f) => f !== 'wrapped' && f !== 'insecure'));
  const senderOnly = new Set(['sender', 'route', 'files', 'original', 'headers']);
  const tabs = [
    { id: 'sender', name: 'Sender checks', body: <SenderPanel report={report} onOptions={onOptions} /> },
    { id: 'route', name: 'Route', count: report.hops.length, body: <RoutePanel report={report} /> },
    { id: 'links', name: 'Links', count: report.links.length, alert: flagged, body: <LinksPanel report={report} /> },
    { id: 'files', name: 'Files', count: report.attachments.length, alert: report.attachments.some((a) => a.severity === 'critical' || a.severity === 'serious'), body: <AttachmentsPanel result={result} onSources={onSources} /> },
    { id: 'original', name: 'Original', body: <OriginalPanel report={report} /> },
    { id: 'headers', name: 'Headers', count: report.headers.length, body: <HeadersPanel report={report} /> },
    { id: 'export', name: 'Export', body: <ExportPanel report={report} all={all} /> },
  ].filter((t) => noun === 'email' || !senderOnly.has(t.id));
  const onKeys = (e: KeyboardEvent) => {
    const at = tabs.findIndex((t) => t.id === tab);
    const next = { ArrowRight: (at + 1) % tabs.length, ArrowLeft: (at + tabs.length - 1) % tabs.length, Home: 0, End: tabs.length - 1 }[e.key];
    if (next === undefined) return;
    e.preventDefault();
    setTab(tabs[next]!.id);
    tablist.current?.querySelectorAll<HTMLButtonElement>('[role=tab]')[next]?.focus();
  };
  const areas = (Object.keys(categoryName) as Category[]).filter((c) => report.findings.some((f) => f.category === c));
  const letter = { report, marks, active: regions, onPick: pickFromLetter };

  return (
    <article className={`report tone-${verdictTone[report.verdict]}`}>
      <section className="verdict">
        <div className="verdict-main">
          <h1 className="headline">{report.headline}</h1>
          <p className="verdict-summary">{report.tactic && <><strong>{verdictText[report.verdict].label}: {report.tactic.charAt(0).toLowerCase() + report.tactic.slice(1)}.</strong> </>}{report.summary}</p>
        </div>
        <div className="verdict-side">
          <h2>What to do</h2>
          <ul className="actions">{report.actions.map((a) => <li key={a}>{a}</li>)}</ul>
          <Wedge report={report} />
        </div>
      </section>

      <section className="inspect" ref={inspect} aria-label={`The ${noun} and what was found in it`}>
        <div className="monitor">
          <div className="segments" role="group" aria-label="View">
            <button type="button" aria-pressed={scan > 50} onClick={() => setScan(100)}>As you’d see it</button>
            <button type="button" aria-pressed={scan <= 50} onClick={() => setScan(0)}>X-ray</button>
          </div>
          <div className={`monitor-screen${folded ? ' folded' : ''}`} role="region" aria-label={`The ${noun}`} onKeyUp={(e) => unfoldFor(e.target as Element)}>
            <ScanStage scan={scan} onScan={setScan} label={`Slide between the ${noun} as you’d see it and its X-ray`}
              plain={<Letter {...letter} live={false} />} xray={<Letter {...letter} live />} />
          </div>
          {tall && <button type="button" className="button unfold" aria-expanded={unfolded} onClick={() => setUnfolded(!unfolded)}>{unfolded ? `Fold the ${noun}` : `Show the whole ${noun}`}</button>}
        </div>

        <div className="reasons">
          <h2>{report.verdict === 'dangerous' || report.verdict === 'suspicious' ? 'What gave it away' : 'What the scan found'}</h2>
          {areas.length > 1 && (
            <div className="filters" role="group" aria-label="Filter reasons by area">
              <button type="button" aria-pressed={!picked} onClick={() => setPicked(null)}>All</button>
              {areas.map((c) => <button key={c} type="button" aria-pressed={picked === c} onClick={() => setPicked(picked === c ? null : c)}>{categoryName[c]}{report.categoryScores[c] > 0 && <span title="Risk points from this area">+{report.categoryScores[c]}</span>}</button>)}
            </div>
          )}
          {shown.length ? (
            <ul className="reason-list">
              {visible.map((f) => <Reason key={f.id} finding={f} noun={noun} open={active === f.id} onToggle={() => setActive(active === f.id ? null : f.id)} onShow={showInLetter} />)}
            </ul>
          ) : <p className="empty">No check raised anything.</p>}
          {!picked && shown.length > 7 && (
            <button type="button" className="button" aria-expanded={expanded} onClick={() => setExpanded(!expanded)}>{expanded ? 'Show the strongest only' : `Show ${shown.length - visible.length} more`}</button>
          )}
          {related.length > 0 && (
            <div className="related">
              <h3>Linked to others here</h3>
              <ul>{related.map((r) => <li key={r.key}><button type="button" className="link-button" onClick={() => onOpen(r.key)}>{r.title}</button> also uses {r.shared[0]}{r.shared.length > 1 ? ` and ${r.shared.length - 1} more of the same` : ''}</li>)}</ul>
            </div>
          )}
          <details className="coverage">
            <summary>What was and wasn’t checked</summary>
            <ul>{report.coverage.map((c) => <li key={c.check}><ToneIcon tone={c.status === 'done' ? 'good' : 'neutral'} label={c.status === 'done' ? 'Checked' : 'Not checked'} size={20} /><span><strong>{c.check}</strong> {c.note}</span></li>)}</ul>
          </details>
        </div>
        <svg className={`wire-line${current ? ` tone-${severityTone[current.severity]}` : ''}`} aria-hidden="true"><path ref={line} /></svg>
      </section>

      <section className="evidence-area" aria-label="Full details">
        <div className="tabs" role="tablist" aria-label="Full details" ref={tablist} onKeyDown={onKeys}>
          {tabs.map((t) => (
            <button key={t.id} type="button" role="tab" id={`tab-${t.id}`} aria-selected={tab === t.id} aria-controls={`panel-${t.id}`} tabIndex={tab === t.id ? 0 : -1} onClick={() => setTab(t.id)}>
              {t.name}{t.count !== undefined && <span className="count">{t.count}</span>}{t.alert && <ToneIcon tone="serious" label="has warnings" size={18} />}
            </button>
          ))}
        </div>
        {tabs.filter((t) => t.id === tab).map((t) => (
          <div key={t.id} role="tabpanel" id={`panel-${t.id}`} aria-labelledby={`tab-${t.id}`} tabIndex={0} className="panel">{t.body}</div>
        ))}
      </section>
    </article>
  );
}
