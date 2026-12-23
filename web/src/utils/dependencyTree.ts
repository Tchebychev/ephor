import type { DependencyGraph } from "../types/domain";

export interface GraphIndex {
  children: number[][];
  parents: number[][];
  roots: Set<number>;
  direct: Set<number>;
  /** Packages without a path from a root, listed directly under their manifest. */
  orphans: number[];
}

export interface TreeRow {
  /** Unique per occurrence: graph index followed by the package path. */
  key: string;
  parentKey: string | null;
  graph: number;
  /** `null` for the manifest node. */
  pkg: number | null;
  level: number;
  setSize: number;
  posInSet: number;
  expandable: boolean;
  expanded: boolean;
  mark: "cycle" | "repeated" | null;
}

export function indexGraph(graph: DependencyGraph): GraphIndex {
  const count = graph.packages.length;
  const children: number[][] = Array.from({ length: count }, () => []);
  const parents: number[][] = Array.from({ length: count }, () => []);
  for (const [parent, child] of graph.edges) {
    if (parent < count && child < count) {
      children[parent].push(child);
      parents[child].push(parent);
    }
  }
  const byLabel = (a: number, b: number) =>
    graph.packages[a].name.localeCompare(graph.packages[b].name) ||
    graph.packages[a].version.localeCompare(graph.packages[b].version) ||
    a - b;
  for (const list of children) list.sort(byLabel);
  for (const list of parents) list.sort(byLabel);

  const roots = new Set(graph.roots.filter((root) => root < count));
  const direct = new Set<number>();
  for (const root of roots) {
    for (const child of children[root]) {
      if (!roots.has(child)) direct.add(child);
    }
  }

  const reached = reachable(children, roots);
  const orphans: number[] = [];
  const unreached = Array.from({ length: count }, (_, i) => i).filter((i) => !reached.has(i));
  unreached.sort((a, b) => Number(parents[a].length > 0) - Number(parents[b].length > 0) || byLabel(a, b));
  for (const orphan of unreached) {
    if (!reached.has(orphan)) {
      orphans.push(orphan);
      for (const node of reachable(children, [orphan])) reached.add(node);
    }
  }
  return { children, parents, roots, direct, orphans };
}

function reachable(next: number[][], start: Iterable<number>): Set<number> {
  const seen = new Set<number>();
  const pending = [...start];
  while (pending.length > 0) {
    const node = pending.pop()!;
    if (!seen.has(node)) {
      seen.add(node);
      pending.push(...next[node]);
    }
  }
  return seen;
}

/** `targets` and every package leading to them. */
export function ancestorsOf(index: GraphIndex, targets: Iterable<number>): Set<number> {
  return reachable(index.parents, targets);
}

/** One shortest path from each direct dependency reaching `target`, root side first. */
export function pathsFromDirect(index: GraphIndex, target: number): number[][] {
  const next = new Map<number, number>();
  const seen = new Set([target]);
  const queue = [target];
  for (let head = 0; head < queue.length; head += 1) {
    const node = queue[head];
    for (const parent of index.parents[node]) {
      if (!seen.has(parent)) {
        seen.add(parent);
        next.set(parent, node);
        queue.push(parent);
      }
    }
  }
  return [...index.direct]
    .filter((direct) => seen.has(direct))
    .map((direct) => {
      const path = [direct];
      let node = direct;
      while (next.has(node)) {
        node = next.get(node)!;
        path.push(node);
      }
      return path;
    });
}

/**
 * Rows of the expanded nodes. With a `filter` (packages to keep per graph), every kept package is
 * expanded once by default and its later occurrences stay collapsed.
 */
export function visibleRows(
  indexes: GraphIndex[],
  toggled: ReadonlyMap<string, boolean>,
  filter: Array<Set<number> | null> | null,
): TreeRow[] {
  const rows: TreeRow[] = [];
  const shownGraphs = indexes
    .map((_, graph) => graph)
    .filter((graph) => !filter || (filter[graph]?.size ?? 0) > 0);

  shownGraphs.forEach((graph, position) => {
    const index = indexes[graph];
    const kept = filter?.[graph] ?? null;
    const keep = (list: Iterable<number>) =>
      kept ? [...list].filter((pkg) => kept.has(pkg)) : [...list];
    const key = `${graph}`;
    const expanded = toggled.get(key) ?? true;
    rows.push({
      key,
      parentKey: null,
      graph,
      pkg: null,
      level: 1,
      setSize: shownGraphs.length,
      posInSet: position + 1,
      expandable: true,
      expanded,
      mark: null,
    });
    if (!expanded) return;

    const expandedPackages = new Set<number>();
    const path = new Set<number>();
    const visit = (pkg: number, parentKey: string, level: number, setSize: number, posInSet: number) => {
      const rowKey = `${parentKey}/${pkg}`;
      const children = keep(index.children[pkg]);
      const cycle = path.has(pkg);
      const repeated = kept !== null && expandedPackages.has(pkg);
      const expandable = children.length > 0 && !cycle;
      const byDefault = kept ? !repeated : index.roots.has(pkg);
      const open = expandable && (toggled.get(rowKey) ?? byDefault);
      rows.push({
        key: rowKey,
        parentKey,
        graph,
        pkg,
        level,
        setSize,
        posInSet,
        expandable,
        expanded: open,
        mark: cycle ? "cycle" : repeated && !open && expandable ? "repeated" : null,
      });
      if (!open) return;
      expandedPackages.add(pkg);
      path.add(pkg);
      children.forEach((child, i) => visit(child, rowKey, level + 1, children.length, i + 1));
      path.delete(pkg);
    };

    const tops = keep([...index.roots, ...index.orphans]);
    tops.forEach((pkg, i) => visit(pkg, key, 2, tops.length, i + 1));
  });
  return rows;
}
