import type { GraphEdge, GraphNode } from '@cloudgraph/engine';

export const NODE = { width: 196, height: 26 };
const GAP = { column: 118, row: 5, band: 46 };
const WAYPOINT = 12;
const COLUMNS = ['Outsiders', 'People', 'Workloads', 'Roles', 'Data'] as const;

export interface Placed { node: GraphNode; x: number; y: number }
export interface Band { account: string; y: number; height: number }
export interface Layout {
  nodes: Map<string, Placed>;
  edges: Map<string, string>;
  bands: Band[];
  columns: { label: string; x: number }[];
  /** Where the account bands start and end. */
  inner: { left: number; right: number };
}

/** A node, or a place where edges on their way to a further column pass through this one. */
interface Item { id: string; node?: GraphNode; column: number; band: string; height: number; y: number; links: Set<Item> }

const columnOf = (n: GraphNode): number => {
  if (n.kind === 'outsider') return 0;
  if (n.kind === 'user' || n.name.endsWith('(SSO)')) return 1;
  return n.kind === 'workload' ? 2 : n.kind === 'role' ? 3 : 4;
};

/**
 * A layered layout. Columns follow the direction of an attack, and rows are grouped by account, so an edge that leaves
 * its band crosses an account boundary.
 *
 * An edge that skips a column gets a waypoint there. Otherwise it would run behind whatever node happens to be on its
 * way and look like a path through that node. Edges with the same target share their waypoints, which bundles them.
 */
export function layout(nodes: GraphNode[], edges: GraphEdge[], accounts: string[]): Layout {
  const used = COLUMNS.map((label, i) => ({ label, i })).filter(({ i }) => nodes.some((n) => columnOf(n) === i));
  const position = new Map(used.map(({ i }, p) => [i, p]));
  const x = (column: number): number => column * (NODE.width + GAP.column);
  const items = new Map<string, Item>();
  const add = (item: Omit<Item, 'y' | 'links'>): Item => {
    const old = items.get(item.id);
    if (old) return old;
    const made: Item = { ...item, y: 0, links: new Set() };
    items.set(item.id, made);
    return made;
  };
  for (const node of nodes) add({ id: node.id, node, column: position.get(columnOf(node)) ?? 0, band: node.kind === 'outsider' ? '' : node.account ?? '', height: NODE.height + GAP.row });

  const routes = new Map<string, Item[]>();
  for (const e of edges) {
    const [from, to] = [items.get(e.from), items.get(e.to)];
    if (!from || !to) continue;
    const step = Math.sign(to.column - from.column);
    const via = [from];
    for (let c = from.column + step; step !== 0 && c !== to.column; c += step) {
      const waypoint = add({ id: `via ${to.id} ${step} ${c}`, column: c, band: to.band || from.band, height: WAYPOINT });
      via.push(waypoint);
    }
    via.push(to);
    via.forEach((item, i) => { const next = via[i + 1]; if (next) { item.links.add(next); next.links.add(item); } });
    routes.set(e.id, via);
  }

  const bands: Band[] = [];
  const cells: { items: Item[]; top: number; height: number }[] = [];
  const all = [...items.values()];
  let top = 0;
  for (const account of accounts) {
    const inside = all.filter((i) => i.band === account);
    if (!inside.some((i) => i.node)) continue;
    const columns = used.map((_, c) => inside.filter((i) => i.column === c)).filter((c) => c.length);
    const height = Math.max(...columns.map((c) => c.reduce((sum, i) => sum + i.height, 0)));
    bands.push({ account, y: top, height });
    for (const column of columns) {
      column.sort((a, b) => (a.node?.name ?? '~').localeCompare(b.node?.name ?? '~'));
      cells.push({ items: column, top, height });
    }
    top += height + GAP.band;
  }

  const middle = (i: Item): number => i.y + (i.node ? NODE.height : WAYPOINT) / 2;
  const wish = (item: Item): number => {
    const ys = [...item.links].filter((l) => l.column !== item.column && (l.band || l.y)).map(middle);
    return ys.length ? ys.reduce((a, b) => a + b, 0) / ys.length : middle(item);
  };
  /** Keeps the order, and puts every item as close to where it wants to be as its neighbors allow. */
  const settle = ({ items: cell, top: start, height }: (typeof cells)[number], wishes?: Map<Item, number>): void => {
    let rest = cell.reduce((sum, i) => sum + i.height, 0);
    let y = start;
    for (const item of cell) {
      const wanted = wishes ? (wishes.get(item) ?? 0) - (item.node ? NODE.height : WAYPOINT) / 2 : y;
      item.y = Math.max(y, Math.min(wanted, start + height - rest));
      rest -= item.height;
      y = item.y + item.height;
    }
  };
  for (const cell of cells) settle(cell);
  const outsiders = all.filter((i) => i.band === '');
  const settleOutsiders = (): void => {
    const wishes = new Map(outsiders.map((i) => [i, wish(i)]));
    outsiders.sort((a, b) => (wishes.get(a) ?? 0) - (wishes.get(b) ?? 0));
    let floor = 0;
    for (const i of outsiders) { i.y = Math.max(floor, (wishes.get(i) ?? 0) - NODE.height / 2); floor = i.y + i.height * 1.3; }
  };
  for (let round = 0; round < 12; round++) {
    // Alternating the direction lets both ends of an edge follow each other.
    const order = [...cells].sort((a, b) => (round % 2 ? -1 : 1) * ((a.items[0]?.column ?? 0) - (b.items[0]?.column ?? 0)));
    for (const cell of order) {
      const wishes = new Map(cell.items.map((i) => [i, wish(i)]));
      cell.items.sort((a, b) => (wishes.get(a) ?? 0) - (wishes.get(b) ?? 0));
      settle(cell, wishes);
    }
    settleOutsiders();
  }

  const placed = new Map<string, Placed>();
  for (const i of all) if (i.node) placed.set(i.id, { node: i.node, x: x(i.column), y: i.y });
  const first = used.findIndex((c) => c.i > 0);
  return {
    nodes: placed,
    edges: new Map([...routes].map(([id, via]) => [id, draw(via, x, middle)])),
    bands,
    columns: used.map(({ label }, c) => ({ label, x: x(c) })),
    inner: { left: x(Math.max(0, first)) - 14, right: x(used.length - 1) + NODE.width + 66 },
  };
}

function draw(via: Item[], x: (column: number) => number, middle: (i: Item) => number): string {
  const [from, to] = [via[0] as Item, via[via.length - 1] as Item];
  if (from.column === to.column) {
    const side = x(from.column) + NODE.width;
    const [y1, y2] = [middle(from), middle(to)];
    const out = side + Math.min(80, 24 + Math.abs(y2 - y1) / 5);
    return `M${side} ${y1}C${out} ${y1} ${out} ${y2} ${side + 6} ${y2}`;
  }
  const forward = to.column > from.column;
  const near = (c: number): number => x(c) + (forward ? 0 : NODE.width);
  const far = (c: number): number => x(c) + (forward ? NODE.width : 0);
  let path = `M${far(from.column)} ${middle(from)}`;
  for (let i = 1; i < via.length; i++) {
    const [a, b] = [via[i - 1] as Item, via[i] as Item];
    const end = near(b.column) - (b === to ? (forward ? 6 : -6) : 0);
    const mid = (far(a.column) + end) / 2;
    path += `C${mid} ${middle(a)} ${mid} ${middle(b)} ${end} ${middle(b)}`;
    if (b !== to) path += `H${far(b.column)}`;
  }
  return path;
}
