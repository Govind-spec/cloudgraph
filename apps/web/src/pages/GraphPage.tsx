import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from 'react';
import type { GraphEdge, GraphNode } from '@cloudgraph/engine';
import type { PageProps } from '../App.tsx';
import type { Loaded } from '../protocol.ts';
import { Combobox, Glyph, GlyphShape, SeverityLabel } from '../ui.tsx';
import { layout, NODE } from './layout.ts';

const KIND_LABEL: Record<GraphNode['kind'], string> = { outsider: 'Outsider', user: 'User', role: 'Role', workload: 'Workload', data: 'Data' };
const VERB: Record<GraphEdge['kind'], string> = { assume: 'may assume', escalate: 'can take over', read: 'can read', 'runs-as': 'runs as' };

/** Fits the box. The column already says that an account is external. */
const short = (n: GraphNode): string => {
  const name = n.kind === 'outsider' ? n.name.replace(/^External account /, 'Account ') : n.name;
  return name.length > 24 ? `${name.slice(0, 23)}…` : name;
};

interface View { x: number; y: number; k: number }

export function GraphPage({ data, route: path, go }: PageProps) {
  const { graph, analysis } = data;
  const finding = analysis.findings.find((f) => f.id === path[0]);
  const [everything, setEverything] = useState(false);
  const [account, setAccount] = useState('');
  const [selected, setSelected] = useState<string | null>(null);
  const [hovered, setHovered] = useState<string | null>(null);
  const names = useMemo(() => new Map(graph.nodes.map((n) => [n.id, n])), [graph]);

  /** Identities that rewrite their own permissions, or create a stronger role. No edge can show that. */
  const rising = useMemo(() => new Set(analysis.findings.flatMap((f) => f.steps.flatMap((s, i) => (
    s.target !== s.actor && names.has(s.target) ? [] : i === 0 ? [s.actor, ...f.entryPoints.filter((e) => f.subjects.includes(e.id)).map((e) => e.id)] : [s.actor])))), [analysis, names]);

  const { nodes, edges } = useMemo(() => {
    const inAccount = (id: string): boolean => !account || names.get(id)?.account === account;
    const chosen = graph.edges.filter((e) => (everything || e.findings.length > 0) && (inAccount(e.from) || inAccount(e.to)));
    const ids = new Set(chosen.flatMap((e) => [e.from, e.to]));
    for (const id of rising) if (names.has(id) && inAccount(id)) ids.add(id);
    if (everything) for (const n of graph.nodes) if (inAccount(n.id) && (n.kind !== 'outsider' || ids.has(n.id))) ids.add(n.id);
    if (selected && names.has(selected)) ids.add(selected);
    for (const s of finding?.subjects ?? []) if (names.has(s)) ids.add(s);
    return { nodes: graph.nodes.filter((n) => ids.has(n.id)), edges: chosen };
  }, [graph, names, everything, account, selected, rising, finding]);
  const plan = useMemo(() => layout(nodes, edges, analysis.accounts.map((a) => a.id)), [nodes, edges, analysis]);

  /** What stands out: the path of a finding, or everything next to the node in focus. */
  const focus = hovered ?? selected;
  const shown = useMemo(() => {
    if (!finding) return null;
    const on = edges.filter((e) => e.findings.includes(finding.id));
    return { edges: on, nodes: [...on.flatMap((e) => [e.from, e.to]), ...finding.subjects] };
  }, [edges, finding]);
  const lit = useMemo(() => {
    if (!focus) return shown && { edges: new Set(shown.edges.map((e) => e.id)), nodes: new Set(shown.nodes) };
    const on = edges.filter((e) => e.from === focus || e.to === focus);
    return { edges: new Set(on.map((e) => e.id)), nodes: new Set([...on.flatMap((e) => [e.from, e.to]), focus]) };
  }, [edges, focus, shown]);

  const frame = useRef<HTMLDivElement>(null);
  const [view, setView] = useState<View>({ x: 0, y: 0, k: 1 });
  /** Shows the given nodes, or all. Unless everything has to be visible, text stays large enough to read. */
  const fit = useCallback((ids?: Set<string>, whole = false) => {
    const outer = frame.current?.getBoundingClientRect();
    if (!outer) return;
    const box = { width: outer.width, height: outer.height - (outer.width > 760 ? 54 : 0) }; // the legend covers the rest
    const at = [...plan.nodes.values()].filter((p) => !ids?.size || ids.has(p.node.id));
    if (!at.length) return;
    const [x1, y1] = [Math.min(...at.map((p) => p.x)) - 30, Math.min(...at.map((p) => p.y)) - 60];
    const [x2, y2] = [Math.max(...at.map((p) => p.x)) + NODE.width + 80, Math.max(...at.map((p) => p.y)) + NODE.height + 30];
    const wide = Math.min(1.25, box.width / (x2 - x1));
    const k = whole ? Math.max(0.12, Math.min(wide, box.height / (y2 - y1))) : Math.max(0.6, Math.min(wide, Math.max(box.height / (y2 - y1), 0.7)));
    setView({ k, x: Math.max(0, (box.width - (x2 - x1) * k) / 2) - x1 * k, y: Math.max(0, (box.height - (y2 - y1) * k) / 2) - y1 * k });
  }, [plan]);
  // Selecting a node must not move the picture under the pointer, so this depends on the filters only.
  useLayoutEffect(() => { fit(shown ? new Set(shown.nodes) : undefined); }, [everything, account, finding]);

  const zoom = useCallback((factor: number, cx?: number, cy?: number) => {
    const box = frame.current?.getBoundingClientRect();
    if (!box) return;
    const [px, py] = [cx ?? box.width / 2, cy ?? box.height / 2];
    setView((v) => {
      const k = Math.min(3, Math.max(0.12, v.k * factor));
      return { k, x: px - ((px - v.x) * k) / v.k, y: py - ((py - v.y) * k) / v.k };
    });
  }, []);
  useEffect(() => {
    const el = frame.current;
    if (!el) return;
    const wheel = (e: WheelEvent): void => {
      e.preventDefault();
      const box = el.getBoundingClientRect();
      if (e.ctrlKey || e.metaKey) zoom(Math.exp(-e.deltaY / 120), e.clientX - box.left, e.clientY - box.top);
      else setView((v) => ({ ...v, x: v.x - e.deltaX, y: v.y - e.deltaY }));
    };
    el.addEventListener('wheel', wheel, { passive: false });
    return () => el.removeEventListener('wheel', wheel);
  }, [zoom]);

  const drag = useRef<{ x: number; y: number; moved: boolean } | null>(null);
  const select = (id: string | null): void => { setSelected(id); if (finding) go('graph'); };
  const node = selected ? names.get(selected) : undefined;

  return (
    <div className="graph-page">
      <h1 className="sr-only">Graph</h1>
      <div className="toolbar">
        <Combobox label="Find" placeholder="Name of an identity or resource" value={selected ?? ''} onChange={(id) => { if (names.has(id)) { select(id); const p = plan.nodes.get(id); if (p) fit(new Set([id, ...edges.filter((e) => e.from === id || e.to === id).flatMap((e) => [e.from, e.to])])); } else setSelected(null); }}
          options={graph.nodes.map((n) => ({ value: n.id, label: n.name, hint: KIND_LABEL[n.kind].toLowerCase() }))} />
        <div className="field"><label htmlFor="graph-account">Account</label>
          <select id="graph-account" value={account} onChange={(e) => setAccount(e.target.value)}><option value="">All accounts</option>{analysis.accounts.map((a) => <option key={a.id} value={a.id}>{a.name}</option>)}</select></div>
        <div className="segmented" role="group" aria-label="What to show">
          <button type="button" aria-pressed={!everything} onClick={() => setEverything(false)}>Attack paths</button>
          <button type="button" aria-pressed={everything} onClick={() => setEverything(true)}>Everything</button>
        </div>
        <div className="zoom"><button type="button" onClick={() => zoom(1 / 1.3)} aria-label="Zoom out">−</button><button type="button" onClick={() => fit(undefined, true)}>Fit</button><button type="button" onClick={() => zoom(1.3)} aria-label="Zoom in">+</button></div>
      </div>
      {finding && <p className="graph-note"><SeverityLabel level={finding.risk.severity} score={finding.risk.score} /><a href={`#/findings/${finding.id}`}>{finding.title}</a><button type="button" className="quiet" onClick={() => go('graph')}>Clear</button></p>}
      <div className="graph-body">
        <div className={`canvas ${lit ? 'has-focus' : ''}`} ref={frame}
          onPointerDown={(e) => { if (e.button === 0) drag.current = { x: e.clientX, y: e.clientY, moved: false }; }}
          onPointerMove={(e) => {
            const d = drag.current;
            if (!d) return;
            const [dx, dy] = [e.clientX - d.x, e.clientY - d.y];
            if (!d.moved && Math.hypot(dx, dy) < 4) return;
            if (!d.moved) e.currentTarget.setPointerCapture(e.pointerId);
            drag.current = { x: e.clientX, y: e.clientY, moved: true };
            setView((v) => ({ ...v, x: v.x + dx, y: v.y + dy }));
          }}
          onPointerUp={(e) => { if (drag.current && !drag.current.moved && !(e.target as Element).closest('.node')) select(null); drag.current = null; }}
          onPointerCancel={() => { drag.current = null; }}
        >
          <svg role="group" aria-label="Graph of identities, workloads and data">
            <defs>{['plain', 'risk', 'lit'].map((id) => <marker key={id} id={`arrow-${id}`} className={`arrow-${id}`} viewBox="0 0 8 8" refX="6.5" refY="4" markerWidth="7" markerHeight="7" markerUnits="userSpaceOnUse" orient="auto-start-reverse"><path d="M0 .5 7.5 4 0 7.5z" /></marker>)}</defs>
            <g transform={`translate(${view.x} ${view.y}) scale(${view.k})`}>
              {plan.columns.map((c) => <text key={c.label} className="column-label" x={c.x} y={-38}>{c.label}</text>)}
              {plan.bands.map((b) => <g key={b.account} className="band"><rect x={plan.inner.left} y={b.y - 28} width={plan.inner.right - plan.inner.left} height={b.height + 36} rx="8" /><text x={plan.inner.left + 10} y={b.y - 11}>{analysis.accounts.find((a) => a.id === b.account)?.name}</text></g>)}
              {edges.map((e) => {
                const d = plan.edges.get(e.id);
                if (!d) return null;
                const on = lit?.edges.has(e.id) ?? false;
                return <path key={e.id} className={`edge edge-${e.kind} ${e.findings.length ? 'edge-risk' : ''} ${on ? 'on' : ''}`} d={d} markerEnd={`url(#arrow-${e.findings.length ? 'risk' : on ? 'lit' : 'plain'})`} />;
              })}
              {[...plan.nodes.values()].map(({ node: n, x, y }) => (
                <g key={n.id} className={`node ${lit?.nodes.has(n.id) ? 'on' : ''} ${selected === n.id ? 'selected' : ''} ${n.admin !== 'none' ? 'is-admin' : ''} ${n.sensitivity === 'restricted' || n.sensitivity === 'confidential' ? 'is-sensitive' : ''}`} transform={`translate(${x} ${y})`}
                  role="button" tabIndex={0} aria-label={`${KIND_LABEL[n.kind]} ${n.name}${n.admin !== 'none' ? ', administrator' : rising.has(n.id) ? ', escalates on its own' : ''}`} aria-pressed={selected === n.id}
                  onClick={() => select(n.id)} onKeyDown={(e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); select(n.id); } }}
                  onPointerEnter={() => { if (!drag.current) setHovered(n.id); }} onPointerLeave={() => setHovered(null)}>
                  <title>{n.name}</title>
                  <rect width={NODE.width} height={NODE.height} rx="6" />
                  <g className={`glyph glyph-${n.kind}`} transform={`translate(15 ${NODE.height / 2})`}><GlyphShape kind={n.kind} /></g>
                  <text x="29" y="17.5">{short(n)}</text>
                  {n.admin === 'none' && rising.has(n.id) && <g className="glyph" transform={`translate(${NODE.width - 14} ${NODE.height / 2}) scale(.8)`}><GlyphShape kind="rise" /></g>}
                  {n.admin !== 'none' && <g className="glyph glyph-goal" transform={`translate(${NODE.width - 14} ${NODE.height / 2}) scale(.8)`}><GlyphShape kind="goal" /></g>}
                </g>
              ))}
            </g>
          </svg>
          {!nodes.length && <p className="empty">{account ? 'No attack path touches this account.' : 'There are no attack paths to draw.'} <button type="button" className="link" onClick={() => setEverything(true)}>Show everything</button></p>}
          <ul className="legend" aria-label="Legend">
            {(Object.keys(KIND_LABEL) as GraphNode['kind'][]).map((k) => <li key={k}><Glyph kind={k} size={14} />{KIND_LABEL[k]}</li>)}
            <li><Glyph kind="goal" size={12} />Administrator</li>
            <li><Glyph kind="rise" size={12} />Escalates on its own</li>
            <li><svg width="26" height="8" aria-hidden="true"><path className="edge edge-risk" d="M0 4h26" /></svg>Part of a finding</li>
            <li><svg width="26" height="8" aria-hidden="true"><path className="edge edge-assume" d="M0 4h26" /></svg>Granted on purpose</li>
            <li><svg width="26" height="8" aria-hidden="true"><path className="edge edge-runs-as" d="M0 4h26" /></svg>Acts as, or holds the keys of</li>
          </ul>
        </div>
        {node && <NodeDetail node={node} data={data} names={names} onSelect={select} />}
      </div>
    </div>
  );
}

function NodeDetail({ node, data, names, onSelect }: { node: GraphNode; data: Loaded; names: Map<string, GraphNode>; onSelect(id: string | null): void }) {
  const principal = data.analysis.principals.find((p) => p.arn === node.id);
  const resource = data.analysis.resources.find((r) => r.arn === node.id);
  const findings = data.analysis.findings.filter((f) => f.subjects.includes(node.id) || f.entryPoints.some((e) => e.id === node.id) || f.steps.some((s) => s.target === node.id));
  const account = data.analysis.accounts.find((a) => a.id === node.account)?.name;
  const edge = (e: GraphEdge, other: string): React.ReactNode => {
    const n = names.get(other);
    return n && <li key={e.id}><button type="button" className="link" onClick={() => onSelect(other)}><Glyph kind={n.kind} size={14} />{n.name}</button><small>{e.techniques.map((t) => `${t.name}${t.conditional ? ' (conditional)' : ''}`).join(', ') || VERB[e.kind]}</small></li>;
  };
  const out = data.graph.edges.filter((e) => e.from === node.id);
  const into = data.graph.edges.filter((e) => e.to === node.id);
  return (
    <aside className="node-detail" aria-label={`Details of ${node.name}`}>
      <button type="button" className="quiet close" onClick={() => onSelect(null)} aria-label="Close details">×</button>
      <p className="muted">{KIND_LABEL[node.kind]}{resource && ` (${resource.type})`}{account && ` in ${account}`}</p>
      <h2>{node.name}</h2>
      <p><code className="arn">{node.id}</code></p>
      <dl className="facts">
        {node.admin !== 'none' && <div><dt>Administrator</dt><dd>{node.admin === 'conditional' ? 'under conditions' : 'yes'}, {node.authorizedAdmin ? 'approved' : 'not approved'}</dd></div>}
        {principal && <div><dt>Exposure</dt><dd>{principal.exposure.label}</dd></div>}
        {principal?.boundary && <div><dt>Permissions boundary</dt><dd>{principal.boundary.split('/').pop()}</dd></div>}
        {principal?.usage && <div><dt>Actions used</dt><dd>{principal.usage.used} of {principal.usage.granted.toLocaleString('en-US')}</dd></div>}
        {resource?.sensitivity && node.kind === 'data' && <div><dt>Sensitivity</dt><dd>{resource.sensitivity}</dd></div>}
        {node.internetFacing && <div><dt>Network</dt><dd>faces the internet</dd></div>}
        {node.self.length > 0 && <div><dt>Can change itself</dt><dd>{node.self.join(', ')}</dd></div>}
      </dl>
      {findings.length > 0 && <><h3>Findings</h3><ul className="short-list">{findings.slice(0, 8).map((f) => <li key={f.id}><a href={`#/findings/${f.id}`}><SeverityLabel level={f.risk.severity} score={f.risk.score} /><span>{f.title}</span></a></li>)}</ul></>}
      {out.length > 0 && <><h3>In one step it gets to</h3><ul className="neighbors">{out.map((e) => edge(e, e.to))}</ul></>}
      {node.admin !== 'none' && <p className="muted">As an administrator it reaches everything else in its account, which is not drawn.</p>}
      {into.length > 0 && <><h3>Reached in one step by</h3><ul className="neighbors">{into.map((e) => edge(e, e.from))}</ul></>}
    </aside>
  );
}
