import {
  useCallback,
  useDeferredValue,
  useEffect,
  useMemo,
  useRef,
  useState,
  type KeyboardEvent,
} from "react";
import { useQuery } from "@tanstack/react-query";
import { useVirtualizer } from "@tanstack/react-virtual";
import { ChevronDown, ChevronRight, ExternalLink, X } from "lucide-react";

import { api } from "../api/client";
import type {
  DependencyGraph,
  DependencyPackage,
  DependencyVulnerability,
  Organization,
  ProjectResponse,
  QualityGateSeverity,
} from "../types/domain";
import { formatTimestamp, gitReferenceLabel } from "../types/domain";
import { ancestorsOf, indexGraph, pathsFromDirect, visibleRows, type TreeRow } from "../utils/dependencyTree";
import { DependencyVulnerabilityLayoutsPrototype } from "./DependencyVulnerabilityLayoutsPrototype";
import { SeverityBadge } from "./Badges";
import type { DependencyPrototypeVariant } from "./DependencyVulnerabilityPrototypeSwitcher";

interface ProjectDependenciesPanelProps {
  organization: Organization;
  project: ProjectResponse;
  gitRef: string | null;
  prototypeVariant: DependencyPrototypeVariant | null;
  onOpenAlert: (alertId: string) => void;
}

const SEVERITY_RANK: Record<string, number> = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
  info: 4,
};

const MAX_PATHS = 20;

const ORIGIN_LABELS: Record<string, string> = {
  private_registry: "privé",
  git: "git",
  path: "local",
  workspace: "workspace",
};

function packageLabel(pkg: DependencyPackage): string {
  return pkg.version ? `${pkg.name}@${pkg.version}` : pkg.name;
}

function mostSevereVulnerability(
  vulnerabilities: readonly DependencyVulnerability[],
): DependencyVulnerability | undefined {
  return [...vulnerabilities].sort(
    (a, b) => (SEVERITY_RANK[a.severity] ?? 5) - (SEVERITY_RANK[b.severity] ?? 5),
  )[0];
}

/** Maven type and classifier, such as `test-jar, tests`. */
function packageQualifiers(pkg: DependencyPackage): string {
  return [pkg.type, pkg.classifier].filter(Boolean).join(", ");
}

function completenessMessage(graph: DependencyGraph): string | null {
  if (graph.completeness === "partial") {
    return `${graph.manifest} : graphe partiel, certains paquets ou liens n’ont pas pu être déterminés.`;
  }
  if (graph.completeness !== "flat") return null;
  const resolvable = graph.ecosystem === "Maven" || graph.ecosystem === "Go";
  return `${graph.manifest} : liens de parenté inconnus${
    resolvable
      ? " ; activez la résolution des registres (Administration → Registres) ou utilisez ephor deps --online."
      : "."
  }`;
}

export function ProjectDependenciesPanel({
  organization,
  project,
  gitRef,
  prototypeVariant,
  onOpenAlert,
}: ProjectDependenciesPanelProps) {
  const query = useQuery({
    queryKey: ["project-dependencies", organization.slug, project.slug, gitRef],
    queryFn: () => api.getProjectDependencies(organization.slug, project.slug, gitRef),
  });
  const data = query.data;
  const graphs = useMemo(() => data?.graphs ?? [], [data]);

  const [search, setSearch] = useState("");
  const [vulnerableOnly, setVulnerableOnly] = useState(false);
  const [toggled, setToggled] = useState<ReadonlyMap<string, boolean>>(() => new Map());
  const [activeKey, setActiveKey] = useState<string | null>(null);
  const [selected, setSelected] = useState<{ graph: number; pkg: number } | null>(null);
  const needle = useDeferredValue(search.trim().toLowerCase());

  useEffect(() => {
    setToggled(new Map());
  }, [needle, vulnerableOnly, data]);
  useEffect(() => {
    setSelected(null);
  }, [data]);

  const indexes = useMemo(() => graphs.map(indexGraph), [graphs]);
  const vulnerabilities = useMemo(() => {
    const map = new Map<string, DependencyVulnerability[]>();
    for (const vulnerability of data?.vulnerabilities ?? []) {
      if (vulnerability.graph == null) continue;
      for (const pkg of vulnerability.packages) {
        const key = `${vulnerability.graph}:${pkg}`;
        map.set(key, [...(map.get(key) ?? []), vulnerability]);
      }
    }
    return map;
  }, [data]);

  const filter = useMemo(() => {
    if (!needle && !vulnerableOnly) return null;
    return graphs.map((graph, g) => {
      const targets = graph.packages.flatMap((pkg, i) =>
        (!vulnerableOnly || vulnerabilities.has(`${g}:${i}`)) &&
        (!needle || packageLabel(pkg).toLowerCase().includes(needle))
          ? [i]
          : [],
      );
      return targets.length > 0 ? ancestorsOf(indexes[g], targets) : null;
    });
  }, [graphs, indexes, needle, vulnerableOnly, vulnerabilities]);

  const rows = useMemo(() => visibleRows(indexes, toggled, filter), [indexes, toggled, filter]);

  const scrollRef = useRef<HTMLDivElement>(null);
  const virtualizer = useVirtualizer({
    count: rows.length,
    getScrollElement: () => scrollRef.current,
    estimateSize: () => 28,
    getItemKey: (index) => rows[index].key,
    overscan: 12,
  });

  const focusRequested = useRef(false);
  const activeRowKey = rows.some((row) => row.key === activeKey) ? activeKey : rows[0]?.key;
  useEffect(() => {
    if (!focusRequested.current) return;
    const element = scrollRef.current?.querySelector<HTMLElement>(
      `[data-row-key="${activeRowKey}"]`,
    );
    if (element) {
      element.focus();
      focusRequested.current = false;
    }
  });

  const moveTo = useCallback(
    (index: number) => {
      const row = rows[index];
      if (!row) return;
      focusRequested.current = true;
      setActiveKey(row.key);
      virtualizer.scrollToIndex(index);
    },
    [rows, virtualizer],
  );

  function toggle(row: TreeRow, open: boolean) {
    setToggled((current) => new Map(current).set(row.key, open));
  }

  function activate(row: TreeRow) {
    setActiveKey(row.key);
    if (row.pkg === null) {
      toggle(row, !row.expanded);
    } else {
      setSelected({ graph: row.graph, pkg: row.pkg });
      const vulnerability = mostSevereVulnerability(
        vulnerabilities.get(`${row.graph}:${row.pkg}`) ?? [],
      );
      if (vulnerability && (prototypeVariant === null || prototypeVariant === "a")) {
        onOpenAlert(vulnerability.alert_id);
      }
    }
  }

  function onKeyDown(event: KeyboardEvent, index: number) {
    const row = rows[index];
    switch (event.key) {
      case "ArrowDown":
        moveTo(index + 1);
        break;
      case "ArrowUp":
        moveTo(index - 1);
        break;
      case "ArrowRight":
        if (row.expandable && !row.expanded) toggle(row, true);
        else if (row.expanded) moveTo(index + 1);
        break;
      case "ArrowLeft":
        if (row.expanded) toggle(row, false);
        else if (row.parentKey) moveTo(rows.findIndex((other) => other.key === row.parentKey));
        break;
      case "Home":
        moveTo(0);
        break;
      case "End":
        moveTo(rows.length - 1);
        break;
      case "Enter":
      case " ":
        activate(row);
        break;
      default:
        return;
    }
    event.preventDefault();
  }

  if (query.isPending) {
    return (
      <div className="cc-dep-state" role="status">
        Chargement des dépendances…
      </div>
    );
  }
  if (query.isError || !data) {
    return (
      <div className="cc-dep-state" role="alert">
        Impossible de charger les dépendances.
      </div>
    );
  }
  if (!data.collected_at) {
    return (
      <div className="cc-dep-state" data-testid="dependencies-empty">
        <div className="cc-admin-empty-state">
          Aucun graphe de dépendances pour {gitReferenceLabel(`refs/${data.ref_kind === "tag" ? "tags" : "heads"}/${data.ref_name}`)}.
          Lancez un scan complet avec le pilier SCA (ScanJob ou <code>ephor scan --upload</code>).
        </div>
      </div>
    );
  }
  if (graphs.length === 0) {
    return (
      <div className="cc-dep-state" data-testid="dependencies-empty">
        <div className="cc-admin-empty-state">Aucun lockfile pris en charge dans le dernier scan.</div>
      </div>
    );
  }

  const packageCount = indexes.reduce(
    (total, index, g) => total + graphs[g].packages.length - index.roots.size,
    0,
  );
  const vulnerableCount = vulnerabilities.size;
  const unlocated = data.vulnerabilities.filter((v) => v.graph == null).length;
  const messages = graphs.map(completenessMessage).filter((m): m is string => m !== null);
  const selectedGraph = selected ? graphs[selected.graph] : null;
  const selectedPackage =
    selectedGraph && selected ? selectedGraph.packages[selected.pkg] : null;
  const selectedDetails =
    selected && selectedGraph && selectedPackage
      ? {
          graph: selectedGraph,
          pkg: selected.pkg,
          paths: pathsFromDirect(indexes[selected.graph], selected.pkg),
          isDirect: indexes[selected.graph].direct.has(selected.pkg),
          vulnerabilities: vulnerabilities.get(`${selected.graph}:${selected.pkg}`) ?? [],
        }
      : null;
  const showFocusedPrototype = prototypeVariant === "c" && selectedDetails !== null;

  return (
    <section
      className={prototypeVariant ? "cc-dep-panel cc-dep-prototype-active" : "cc-dep-panel"}
      aria-label="Dépendances"
      data-testid="dependencies-panel"
    >
      <div className="cc-dep-toolbar">
        <input
          type="search"
          className="cc-input"
          aria-label="Rechercher un paquet"
          placeholder="Rechercher un paquet…"
          data-testid="dependency-search"
          value={search}
          onChange={(event) => setSearch(event.target.value)}
        />
        <label className="cc-dep-check">
          <input
            type="checkbox"
            data-testid="dependency-vulnerable-only"
            checked={vulnerableOnly}
            onChange={(event) => setVulnerableOnly(event.target.checked)}
          />
          Vulnérables uniquement
        </label>
        <span className="cc-dep-summary" data-testid="dependency-summary">
          {packageCount} paquet(s) · {vulnerableCount} vulnérable(s)
          {data.commit_sha ? ` · @${data.commit_sha.slice(0, 7)}` : ""} ·{" "}
          {formatTimestamp(data.collected_at)}
        </span>
      </div>
      {(messages.length > 0 || unlocated > 0) && (
        <div className="cc-dep-banner" role="note" data-testid="dependency-banner">
          {messages.map((message) => (
            <div key={message}>{message}</div>
          ))}
          {unlocated > 0 && (
            <div>
              {unlocated} alerte(s) SCA portent sur des manifestes sans graphe : voir les alertes.
            </div>
          )}
        </div>
      )}
      {rows.length === 0 && !showFocusedPrototype && (
        <div className="cc-dep-state" role="status">
          <div className="cc-admin-empty-state">Aucun paquet ne correspond à ce filtre.</div>
        </div>
      )}
      <div
        ref={scrollRef}
        className={showFocusedPrototype ? "cc-dep-scroll cc-dep-prototype-tree-hidden" : "cc-dep-scroll"}
      >
        <div
          role="tree"
          aria-label="Arbre des dépendances"
          style={{ height: virtualizer.getTotalSize(), position: "relative" }}
        >
          {virtualizer.getVirtualItems().map((item) => {
            const row = rows[item.index];
            const pkg = row.pkg === null ? null : graphs[row.graph].packages[row.pkg];
            const found =
              row.pkg === null ? [] : (vulnerabilities.get(`${row.graph}:${row.pkg}`) ?? []);
            const worst = mostSevereVulnerability(found);
            const isSelected = selected?.graph === row.graph && selected.pkg === row.pkg;
            return (
              <div
                key={row.key}
                ref={virtualizer.measureElement}
                data-index={item.index}
                data-row-key={row.key}
                data-testid="dependency-row"
                role="treeitem"
                aria-level={row.level}
                aria-setsize={row.setSize}
                aria-posinset={row.posInSet}
                aria-expanded={row.expandable ? row.expanded : undefined}
                aria-selected={isSelected}
                tabIndex={row.key === activeRowKey ? 0 : -1}
                className="cc-dep-row"
                style={{
                  transform: `translateY(${item.start}px)`,
                  paddingLeft: 8 + Math.min(row.level - 1, 10) * 14,
                }}
                onClick={() => activate(row)}
                onKeyDown={(event) => onKeyDown(event, item.index)}
              >
                <span
                  className="cc-dep-toggle"
                  aria-hidden="true"
                  onClick={(event) => {
                    if (!row.expandable) return;
                    event.stopPropagation();
                    setActiveKey(row.key);
                    toggle(row, !row.expanded);
                  }}
                >
                  {row.expandable ? (
                    row.expanded ? (
                      <ChevronDown size={13} />
                    ) : (
                      <ChevronRight size={13} />
                    )
                  ) : null}
                </span>
                {pkg === null ? (
                  <span className="cc-dep-manifest">
                    {graphs[row.graph].manifest}
                    <span className="cc-dep-muted"> · {graphs[row.graph].ecosystem}</span>
                  </span>
                ) : (
                  <>
                    <span className="cc-dep-name font-mono">{packageLabel(pkg)}</span>
                    {packageQualifiers(pkg) && (
                      <span className="cc-dep-muted">({packageQualifiers(pkg)})</span>
                    )}
                    {row.pkg !== null && indexes[row.graph].direct.has(row.pkg) && (
                      <span className="cc-badge cc-dep-tag">direct</span>
                    )}
                    {ORIGIN_LABELS[pkg.origin] && (
                      <span className="cc-badge cc-dep-tag" title={pkg.registry_host ?? undefined}>
                        {ORIGIN_LABELS[pkg.origin]}
                      </span>
                    )}
                    {pkg.scope && <span className="cc-dep-muted">{pkg.scope}</span>}
                    {pkg.unanalyzed && <span className="cc-badge cc-dep-tag">non analysé</span>}
                    {pkg.problem && (
                      <span className="cc-dep-problem" title={pkg.problem}>
                        ⚠ incomplet
                      </span>
                    )}
                    {worst && (
                      <span className="cc-dep-vuln" data-testid="dependency-vulnerable">
                        <SeverityBadge severity={worst.severity as QualityGateSeverity} />
                        <span>{found.length} vuln.</span>
                      </span>
                    )}
                  </>
                )}
                {row.mark === "cycle" && <span className="cc-dep-muted">(cycle)</span>}
                {row.mark === "repeated" && <span className="cc-dep-muted">(*)</span>}
              </div>
            );
          })}
        </div>
      </div>
      {selectedDetails && (
        prototypeVariant ? (
          <DependencyVulnerabilityLayoutsPrototype
            key={`${selectedDetails.graph.manifest}:${selectedDetails.pkg}:${prototypeVariant}`}
            variant={prototypeVariant}
            {...selectedDetails}
            onOpenAlert={onOpenAlert}
            onClose={() => setSelected(null)}
          />
        ) : (
          <PackageDetails
            {...selectedDetails}
            onOpenAlert={onOpenAlert}
            onClose={() => setSelected(null)}
          />
        )
      )}
    </section>
  );
}

function PackageDetails({
  graph,
  pkg,
  paths,
  isDirect,
  vulnerabilities,
  onOpenAlert,
  onClose,
}: {
  graph: DependencyGraph;
  pkg: number;
  paths: number[][];
  isDirect: boolean;
  vulnerabilities: DependencyVulnerability[];
  onOpenAlert: (alertId: string) => void;
  onClose: () => void;
}) {
  const target = graph.packages[pkg];
  return (
    <aside className="cc-dep-details" aria-label={`Détails de ${target.name}`} data-testid="dependency-details">
      <div className="cc-dep-details-header">
        <h2 className="font-mono">{packageLabel(target)}</h2>
        <button type="button" className="cc-btn" aria-label="Fermer les détails" onClick={onClose}>
          <X size={13} />
        </button>
      </div>
      <div className="cc-dep-muted">
        {graph.manifest}
        {packageQualifiers(target) ? ` · ${packageQualifiers(target)}` : ""}
        {target.registry_host ? ` · ${target.registry_host}` : ""}
        {target.scope ? ` · ${target.scope}` : ""}
      </div>
      {target.problem && <div className="cc-dep-problem">{target.problem}</div>}
      <h3>Chemins depuis les dépendances directes</h3>
      {paths.length === 0 ? (
        <p className="cc-dep-muted">
          {isDirect ? "Dépendance directe." : "Aucun chemin connu vers ce paquet."}
        </p>
      ) : (
        <ul data-testid="dependency-paths">
          {paths.slice(0, MAX_PATHS).map((path) => (
            <li key={path.join("/")} className="font-mono">
              {path.map((i) => packageLabel(graph.packages[i])).join(" › ")}
            </li>
          ))}
          {paths.length > MAX_PATHS && <li>… et {paths.length - MAX_PATHS} autres</li>}
        </ul>
      )}
      {vulnerabilities.length > 0 && (
        <>
          <h3>Vulnérabilités</h3>
          <ul>
            {vulnerabilities.map((vulnerability) => (
              <li key={vulnerability.alert_id} className="cc-dep-details-vuln">
                <SeverityBadge severity={vulnerability.severity as QualityGateSeverity} />
                <span>{vulnerability.title}</span>
                {vulnerability.fixed_version && (
                  <span className="cc-dep-muted">corrigé en {vulnerability.fixed_version}</span>
                )}
                {vulnerability.triaged && <span className="cc-dep-muted">triée</span>}
                <button
                  type="button"
                  className="cc-btn"
                  data-testid="dependency-open-alert"
                  onClick={() => onOpenAlert(vulnerability.alert_id)}
                >
                  <ExternalLink size={12} /> Ouvrir l’alerte
                </button>
              </li>
            ))}
          </ul>
        </>
      )}
    </aside>
  );
}
