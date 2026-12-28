import { ArrowLeft } from "lucide-react";

import type {
  DependencyGraph,
  DependencyVulnerability,
  QualityGateSeverity,
} from "../types/domain";
import { SeverityBadge } from "./Badges";
import "./ProjectDependencyFocusView.css";

const MAX_PATHS = 20;

const SEVERITY_RANK: Record<string, number> = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
  info: 4,
};

interface ProjectDependencyFocusViewProps {
  graph: DependencyGraph;
  pkg: number;
  paths: number[][];
  isDirect: boolean;
  vulnerabilities: DependencyVulnerability[];
  onBack: () => void;
}

function packageLabel(graph: DependencyGraph, index: number): string {
  const pkg = graph.packages[index];
  return pkg.version ? `${pkg.name}@${pkg.version}` : pkg.name;
}

export function ProjectDependencyFocusView({
  graph,
  pkg,
  paths,
  isDirect,
  vulnerabilities,
  onBack,
}: ProjectDependencyFocusViewProps) {
  const target = graph.packages[pkg];
  const orderedVulnerabilities = [...vulnerabilities].sort(
    (a, b) => (SEVERITY_RANK[a.severity] ?? 5) - (SEVERITY_RANK[b.severity] ?? 5),
  );
  const openCount = orderedVulnerabilities.filter((vulnerability) => !vulnerability.triaged).length;
  const displayPaths = paths.slice(0, MAX_PATHS);

  return (
    <section
      className="cc-dep-focus"
      aria-label={`Détails de ${target.name}`}
      data-testid="dependency-focus-view"
    >
      <header className="cc-dep-focus-header">
        <button
          type="button"
          className="cc-btn"
          autoFocus
          data-testid="dependency-focus-back"
          onClick={onBack}
        >
          <ArrowLeft size={14} aria-hidden="true" /> Retour à l’arbre
        </button>
        <div>
          <div className="cc-dep-focus-eyebrow">DÉPENDANCE · {graph.ecosystem}</div>
          <h2 className="font-mono">{packageLabel(graph, pkg)}</h2>
          <p>
            {graph.manifest} · {isDirect ? "dépendance directe" : "dépendance transitive"}
          </p>
        </div>
      </header>

      <div className="cc-dep-focus-summary">
        <div>
          <span>Vulnérabilités</span>
          <strong>{orderedVulnerabilities.length}</strong>
        </div>
        <div>
          <span>À traiter</span>
          <strong>{openCount}</strong>
        </div>
        <div>
          <span>Chemins connus</span>
          <strong>{isDirect ? "Directe" : paths.length}</strong>
        </div>
      </div>

      {paths.length > 0 && (
        <details className="cc-dep-focus-paths">
          <summary>Chemins d’introduction</summary>
          <ul data-testid="dependency-paths">
            {displayPaths.map((path) => (
              <li key={path.join("/")} className="font-mono">
                {path.map((index) => packageLabel(graph, index)).join(" › ")}
              </li>
            ))}
            {paths.length > displayPaths.length && (
              <li>… et {paths.length - displayPaths.length} autres</li>
            )}
          </ul>
        </details>
      )}

      <section className="cc-dep-focus-alerts" aria-labelledby="dependency-focus-alerts-title">
        <h3 id="dependency-focus-alerts-title">Vulnérabilités associées</h3>
        {orderedVulnerabilities.length === 0 ? (
          <p className="cc-dep-muted">Aucune vulnérabilité rattachée à ce paquet.</p>
        ) : (
          orderedVulnerabilities.map((vulnerability) => (
            <article
              key={vulnerability.alert_id}
              className="cc-dep-focus-alert"
              data-testid="dependency-vulnerability-row"
            >
              <div className="cc-dep-focus-alert-heading">
                <SeverityBadge severity={vulnerability.severity as QualityGateSeverity} />
                <code>{vulnerability.rule_id}</code>
                <span>{vulnerability.triaged ? "Triée" : "À traiter"}</span>
              </div>
              <div className="cc-dep-focus-alert-main">
                <div>
                  <h4>{vulnerability.title}</h4>
                  <p>
                    {vulnerability.package}@{vulnerability.version} · {vulnerability.manifest}
                  </p>
                </div>
                <div className="cc-dep-focus-fix">
                  <span>Correction recommandée</span>
                  <strong className="font-mono">
                    {vulnerability.fixed_version
                      ? `Mettre à niveau vers ${vulnerability.fixed_version} ou ultérieure`
                      : "Consulter l’avis pour identifier une correction"}
                  </strong>
                </div>
              </div>
            </article>
          ))
        )}
      </section>
    </section>
  );
}
