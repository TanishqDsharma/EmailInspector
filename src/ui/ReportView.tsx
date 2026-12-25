import { useMemo, useRef, useState, type KeyboardEvent } from 'react';
import { thresholds, verdictText, type Category, type Finding, type Report, type Result } from '../engine';
import type { Related, Source } from './App';
import { ToneIcon } from './bits';
import { Envelope } from './Envelope';
import { severityName, severityTone, verdictTone } from './lib';
import { AttachmentsPanel, ExportPanel, HeadersPanel, LinksPanel, MessagePanel, RoutePanel, SenderPanel } from './panels';

const categoryName: Record<Category, string> = {
  authentication: 'Sender checks', identity: 'Identity', links: 'Links', attachments: 'Attachments', content: 'Wording', route: 'Route',
};

function FindingItem({ finding: f }: { finding: Finding }) {
  return (
    <li className="finding">
      <ToneIcon tone={severityTone[f.severity]} label={severityName[f.severity]} size={22} />
      <div>
        <h3>{f.title}</h3>
        <p>{f.detail}</p>
        {!!f.evidence?.length && (
          <ul className="evidence">{f.evidence.map((e, i) => <li key={i}>{e}</li>)}</ul>
        )}
        {f.technique && <p className="technique">MITRE ATT&amp;CK {f.technique.id}, {f.technique.name}</p>}
      </div>
    </li>
  );
}

function RiskBreakdown({ report, picked, onPick }: { report: Report; picked: Category | null; onPick: (c: Category | null) => void }) {
  const limit = thresholds[report.options.sensitivity];
  const rows = (Object.keys(categoryName) as Category[]).map((c) => ({ c, points: report.categoryScores[c], count: report.findings.filter((f) => f.category === c).length }));
  const most = Math.max(...rows.map((r) => r.points), 25);
  return (
    <section className="breakdown" aria-labelledby="risk-title">
      <h2 id="risk-title">Where the risk comes from</h2>
      <div className="meter" role="img" aria-label={`Risk score ${report.score} of 100. Suspicious from ${limit.suspicious}, malicious from ${limit.dangerous}.`}>
        <p className="meter-value"><strong>{report.score}</strong> of 100</p>
        <div className="meter-track">
          <div className={`meter-fill tone-${verdictTone[report.verdict]}`} style={{ width: `${report.score}%` }} />
          <i style={{ left: `${limit.suspicious}%` }} /><i style={{ left: `${limit.dangerous}%` }} />
        </div>
        <div className="meter-labels"><span style={{ left: `${limit.suspicious}%` }}>Suspicious</span><span style={{ left: `${limit.dangerous}%` }}>Malicious</span></div>
      </div>
      <ul className="bars">
        {rows.map(({ c, points, count }) => (
          <li key={c}>
            <button type="button" aria-pressed={picked === c} disabled={!count} onClick={() => onPick(picked === c ? null : c)} title={count ? `Show only ${categoryName[c].toLowerCase()}` : undefined}>
              <span className="bar-name">{categoryName[c]}</span>
              <span className="bar-track"><span style={{ width: `${(points / most) * 100}%` }} /></span>
              <span className="bar-value">{points}</span>
            </button>
          </li>
        ))}
      </ul>
      <p className="muted small">Points per area. Select one to filter the list. Each area is capped, so repeating the same kind of sign stops adding points.</p>
    </section>
  );
}

export function ReportView({ result, all, related, onOpen, onSources, onOptions }: {
  result: Result; all: Report[]; related: Related[]; onOpen: (key: string) => void; onSources: (s: Source[]) => void; onOptions: () => void;
}) {
  const { report } = result;
  const [picked, setPicked] = useState<Category | null>(null);
  const [tab, setTab] = useState('sender');
  const [expanded, setExpanded] = useState(false);
  const tablist = useRef<HTMLDivElement>(null);
  const shown = useMemo(() => report.findings.filter((f) => !picked || f.category === picked), [report, picked]);
  const visible = expanded || picked || shown.length <= 6 ? shown : shown.slice(0, 5);
  const flagged = report.links.filter((l) => l.flags.some((f) => f !== 'wrapped' && f !== 'insecure')).length;

  const tabs = [
    { id: 'sender', name: 'Sender', body: <SenderPanel report={report} onOptions={onOptions} /> },
    { id: 'route', name: 'Route', count: report.hops.length, body: <RoutePanel report={report} /> },
    { id: 'links', name: 'Links', count: report.links.length, alert: flagged > 0, body: <LinksPanel report={report} /> },
    { id: 'attachments', name: 'Attachments', count: report.attachments.length, alert: report.attachments.some((a) => a.severity === 'critical' || a.severity === 'serious'), body: <AttachmentsPanel result={result} onSources={onSources} /> },
    { id: 'message', name: 'Message', body: <MessagePanel report={report} /> },
    { id: 'headers', name: 'Headers', count: report.headers.length, body: <HeadersPanel report={report} /> },
    { id: 'export', name: 'Export', body: <ExportPanel report={report} all={all} /> },
  ];
  const onKeys = (e: KeyboardEvent) => {
    const at = tabs.findIndex((t) => t.id === tab);
    const next = { ArrowRight: (at + 1) % tabs.length, ArrowLeft: (at + tabs.length - 1) % tabs.length, Home: 0, End: tabs.length - 1 }[e.key];
    if (next === undefined) return;
    e.preventDefault();
    setTab(tabs[next]!.id);
    tablist.current?.querySelectorAll<HTMLButtonElement>('[role=tab]')[next]?.focus();
  };

  return (
    <article className={`report tone-${verdictTone[report.verdict]}`}>
      <div className="verdict">
        <Envelope report={report} />
        <div className="verdict-text">
          <h1>{verdictText[report.verdict].headline}</h1>
          <p className="verdict-summary">{report.summary}</p>
          {report.tactic && <p className="tactic">Looks like <strong>{report.tactic.charAt(0).toLowerCase() + report.tactic.slice(1)}</strong></p>}
          <h2>What to do</h2>
          <ul className="actions">{report.actions.map((a) => <li key={a}>{a}</li>)}</ul>
        </div>
      </div>

      <div className="reasons">
        <section aria-labelledby="why-title">
          <div className="section-head">
            <h2 id="why-title">{picked ? `${categoryName[picked]} only` : 'Why'}</h2>
            {picked && <button type="button" className="link-button" onClick={() => setPicked(null)}>Show everything</button>}
          </div>
          {shown.length ? <ul className="findings">{visible.map((f) => <FindingItem key={f.id} finding={f} />)}</ul> : <p className="empty">No check raised anything.</p>}
          {!picked && shown.length > 6 && (
            <button type="button" className="button more" aria-expanded={expanded} onClick={() => setExpanded(!expanded)}>
              {expanded ? 'Show only the strongest reasons' : `Show ${shown.length - visible.length} more reasons`}
            </button>
          )}
        </section>
        <aside>
          <RiskBreakdown report={report} picked={picked} onPick={setPicked} />
          {related.length > 0 && (
            <section aria-labelledby="related-title">
              <h2 id="related-title">Linked emails</h2>
              <ul className="related">
                {related.map((r) => (
                  <li key={r.key}><button type="button" className="link-button" onClick={() => onOpen(r.key)}>{r.title}</button><span>Shares {r.shared[0]}{r.shared.length > 1 ? ` and ${r.shared.length - 1} more` : ''}</span></li>
                ))}
              </ul>
            </section>
          )}
          <section aria-labelledby="coverage-title">
            <h2 id="coverage-title">What was checked</h2>
            <ul className="coverage">
              {report.coverage.map((c) => (
                <li key={c.check} className={c.status}><ToneIcon tone={c.status === 'done' ? 'good' : 'neutral'} label={c.status === 'done' ? 'Checked' : 'Not checked'} size={18} /><span><strong>{c.check}</strong><span>{c.note}</span></span></li>
              ))}
            </ul>
          </section>
        </aside>
      </div>

      <section className="evidence-area" aria-label="Evidence">
        <div className="tabs" role="tablist" aria-label="Evidence" ref={tablist} onKeyDown={onKeys}>
          {tabs.map((t) => (
            <button key={t.id} type="button" role="tab" id={`tab-${t.id}`} aria-selected={tab === t.id} aria-controls={`panel-${t.id}`} tabIndex={tab === t.id ? 0 : -1} onClick={() => setTab(t.id)}>
              {t.name}{t.count !== undefined && <span className="count">{t.count}</span>}{t.alert && <ToneIcon tone="serious" label="has warnings" size={16} />}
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
