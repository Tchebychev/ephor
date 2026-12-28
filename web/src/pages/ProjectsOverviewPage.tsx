import { useMemo, useRef, useState } from "react";
import { useVirtualizer } from "@tanstack/react-virtual";
import { ArrowRight, CheckCircle2, FolderKanban, GitBranch, ShieldAlert } from "lucide-react";

import type { AuthMeResponse, Organization, ProjectResponse } from "../types/domain";
import { HeaderSearch } from "../components/HeaderSearch";
import type { AppView, ProjectRiskSummary } from "../components/LeftRail";
import { LeftRail } from "../components/LeftRail";
import { scmProviderLabel } from "../types/domain";

export interface ProjectsOverviewPageProps {
  me: AuthMeResponse;
  organizations: Organization[];
  selectedOrg: Organization;
  onSelectOrg: (slug: string) => void;
  projects: ProjectResponse[];
  projectRisks: Record<string, ProjectRiskSummary>;
  scopeMode: "global" | "pr";
  prNumber: number | null;
  onChangeScope: (mode: "global" | "pr", prNumber: number | null) => void;
  onOpenProject: (slug: string) => void;
  onNavigate: (view: AppView) => void;
  theme: "dark" | "light";
  onToggleTheme: () => void;
  onLogout: () => void;
}

type ProjectHealthFilter = "all" | "critical" | "with_alerts" | "clean";
type ProjectSortKey = "risk" | "open_desc" | "name_asc";

function getProjectAlertCounts(
  project: ProjectResponse,
  projectRisks: Record<string, ProjectRiskSummary>,
) {
  const fallback = projectRisks[project.slug] ?? { openCount: 0, hasCritical: false };
  return {
    critical: project.critical_alerts_count ?? (fallback.hasCritical ? 1 : 0),
    open: project.open_alerts_count ?? fallback.openCount,
  };
}

export function ProjectsOverviewPage({
  me,
  organizations,
  selectedOrg,
  onSelectOrg,
  projects,
  projectRisks,
  scopeMode,
  prNumber,
  onChangeScope,
  onOpenProject,
  onNavigate,
  theme,
  onToggleTheme,
  onLogout,
}: ProjectsOverviewPageProps) {
  const [search, setSearch] = useState("");
  const [healthFilter, setHealthFilter] = useState<ProjectHealthFilter>("all");
  const [sortBy, setSortBy] = useState<ProjectSortKey>("risk");
  const scrollRef = useRef<HTMLDivElement | null>(null);

  const stats = useMemo(() => {
    let critical = 0;
    let vulnerable = 0;
    let clean = 0;
    for (const p of projects) {
      const counts = getProjectAlertCounts(p, projectRisks);
      if (counts.critical > 0) critical += 1;
      else if (counts.open > 0) vulnerable += 1;
      else clean += 1;
    }
    return { total: projects.length, critical, vulnerable, clean };
  }, [projects, projectRisks]);

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    const list = projects.filter((p) => {
      const counts = getProjectAlertCounts(p, projectRisks);
      if (healthFilter === "critical" && counts.critical === 0) return false;
      if (healthFilter === "with_alerts" && (counts.open === 0 || counts.critical > 0)) return false;
      if (healthFilter === "clean" && counts.open > 0) return false;
      if (q) {
        const hay = `${p.name} ${p.slug} ${p.subpath ?? ""} ${p.default_branch}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });

    list.sort((a, b) => {
      const aCounts = getProjectAlertCounts(a, projectRisks);
      const bCounts = getProjectAlertCounts(b, projectRisks);
      if (sortBy === "name_asc") return a.name.localeCompare(b.name);
      if (sortBy === "open_desc") {
        if (bCounts.open !== aCounts.open) return bCounts.open - aCounts.open;
        return a.name.localeCompare(b.name);
      }
      const riskRank = (counts: { critical: number; open: number }) =>
        counts.critical > 0 ? 0 : counts.open > 0 ? 1 : 2;
      if (riskRank(aCounts) !== riskRank(bCounts)) {
        return riskRank(aCounts) - riskRank(bCounts);
      }
      if (bCounts.critical !== aCounts.critical) {
        return bCounts.critical - aCounts.critical;
      }
      if (bCounts.open !== aCounts.open) return bCounts.open - aCounts.open;
      return a.name.localeCompare(b.name);
    });
    return list;
  }, [projects, projectRisks, search, healthFilter, sortBy]);

  const virtualizer = useVirtualizer({
    count: filtered.length,
    getScrollElement: () => scrollRef.current,
    estimateSize: () => 56,
    overscan: 12,
  });

  const virtualItems = virtualizer.getVirtualItems();

  return (
    <div className="cc-admin-shell" data-testid="projects-overview-page">
      <LeftRail
        me={me}
        organizations={organizations}
        selectedOrg={selectedOrg}
        onSelectOrg={onSelectOrg}
        projects={projects}
        projectRisks={projectRisks}
        selectedProject={null}
        onSelectProject={(slug) => {
          if (slug) onOpenProject(slug);
        }}
        scopeMode={scopeMode}
        prNumber={prNumber}
        onChangeScope={onChangeScope}
        qualityGate={null}
        activeView={{ kind: "projects" }}
        onNavigate={onNavigate}
        theme={theme}
        onToggleTheme={onToggleTheme}
        onLogout={onLogout}
      />

      <main style={{ display: "flex", flexDirection: "column", minWidth: 0, overflow: "hidden" }}>
        {/* Top Header with Global Searchbar */}
        <header
          style={{
            padding: "11px 20px",
            borderBottom: "1px solid var(--border-subtle)",
            background: "var(--bg-topbar)",
            display: "flex",
            flexWrap: "wrap",
            alignItems: "center",
            justifyContent: "space-between",
            gap: 14,
          }}
        >
          <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
            <FolderKanban size={17} style={{ color: "var(--accent-border)" }} />
            <div>
              <h1 style={{ margin: 0, fontSize: 15, fontWeight: 700, color: "var(--text-strong)" }}>
                Projets — {selectedOrg.name}
              </h1>
              <div style={{ fontSize: 11.5, color: "var(--text-muted)" }}>
                {stats.total} projet(s) · sélectionnez un projet pour inspecter tous ses problèmes
              </div>
            </div>
          </div>

          <HeaderSearch
            value={search}
            onChange={setSearch}
            projects={projects}
            projectRisks={projectRisks}
            onJumpToProject={onOpenProject}
            onOpenProjectsDirectory={() => onNavigate({ kind: "projects" })}
            placeholder="Rechercher un projet par nom, slug, branche ou subpath…"
            testId="projects-header-search-input"
            showProjectDropdown={false}
          />
        </header>

        {/* Summary KPI Strip + Filters */}
        <div
          style={{
            padding: "12px 20px",
            borderBottom: "1px solid var(--border-subtle)",
            background: "var(--bg-canvas)",
            display: "flex",
            flexWrap: "wrap",
            alignItems: "center",
            justifyContent: "space-between",
            gap: 10,
          }}
        >
          <div style={{ display: "flex", flexWrap: "wrap", gap: 6, alignItems: "center" }}>
            <button
              type="button"
              data-testid="projects-filter-all"
              className={`cc-chip ${healthFilter === "all" ? "cc-chip-active" : ""}`}
              onClick={() => setHealthFilter("all")}
            >
              Tous ({stats.total})
            </button>
            <button
              type="button"
              data-testid="projects-filter-critical"
              className={`cc-chip ${healthFilter === "critical" ? "cc-chip-active" : ""}`}
              onClick={() => setHealthFilter("critical")}
            >
              Critiques ({stats.critical})
            </button>
            <button
              type="button"
              data-testid="projects-filter-with_alerts"
              className={`cc-chip ${healthFilter === "with_alerts" ? "cc-chip-active" : ""}`}
              onClick={() => setHealthFilter("with_alerts")}
            >
              Vulnérables ({stats.vulnerable})
            </button>
            <button
              type="button"
              data-testid="projects-filter-clean"
              className={`cc-chip ${healthFilter === "clean" ? "cc-chip-active" : ""}`}
              onClick={() => setHealthFilter("clean")}
            >
              Sains ({stats.clean})
            </button>
          </div>

          <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
            <label htmlFor="projects-sort-select" style={{ fontSize: 11.5, color: "var(--text-muted)" }}>
              Tri :
            </label>
            <select
              id="projects-sort-select"
              className="cc-input"
              value={sortBy}
              onChange={(e) => setSortBy(e.target.value as ProjectSortKey)}
              style={{ fontSize: 12, padding: "4px 8px" }}
            >
              <option value="risk">Risque décroissant</option>
              <option value="open_desc">Alertes ouvertes</option>
              <option value="name_asc">Nom (A → Z)</option>
            </select>
          </div>
        </div>

        {/* Column Header */}
        <div
          style={{
            display: "grid",
            gridTemplateColumns: "minmax(220px, 2.2fr) 130px 120px 110px 120px 130px 150px",
            gap: 12,
            padding: "9px 20px",
            fontSize: 10.5,
            fontWeight: 700,
            textTransform: "uppercase",
            letterSpacing: "0.06em",
            color: "var(--text-dim)",
            background: "var(--bg-table-head)",
            borderBottom: "1px solid var(--border-subtle)",
          }}
        >
          <span>Projet</span>
          <span>Branche par défaut</span>
          <span>État</span>
          <span>Critiques</span>
          <span>Ouvertes</span>
          <span>Security Gate</span>
          <span style={{ textAlign: "right" }}>Action</span>
        </div>

        {/* Virtualized Project Rows (handles 1000+ projects smoothly) */}
        <div ref={scrollRef} style={{ flex: 1, overflowY: "auto" }}>
          {filtered.length === 0 ? (
            <div style={{ padding: 36, textAlign: "center", color: "var(--text-muted)", fontSize: 13 }}>
              Aucun projet ne correspond à ces critères.
            </div>
          ) : (
            <div style={{ height: virtualizer.getTotalSize(), position: "relative" }}>
              {virtualItems.map((vRow) => {
                const proj = filtered[vRow.index];
                const counts = getProjectAlertCounts(proj, projectRisks);
                const openCount = counts.open;
                const critCount = counts.critical;
                const isClean = openCount === 0;
                const providerLabel = scmProviderLabel(proj.scm_provider);
                const integrationLabel =
                  providerLabel && proj.is_public_scm ? `${providerLabel} public` : providerLabel;
                const securityGateLabel =
                  proj.effective_security_gate_name ||
                  (proj.quality_gate_min_severity
                    ? `Legacy override (${proj.quality_gate_min_severity.toUpperCase()})`
                    : `Default (${proj.effective_quality_gate_min_severity.toUpperCase()})`);
                const dotColor = critCount > 0 ? "#ef4444" : openCount > 0 ? "#f59e0b" : "#22c55e";

                return (
                  <div
                    key={proj.id}
                    data-testid={`project-overview-row-${proj.slug}`}
                    onClick={() => onOpenProject(proj.slug)}
                    role="button"
                    tabIndex={0}
                    onKeyDown={(e) => {
                      if (e.key === "Enter" || e.key === " ") {
                        e.preventDefault();
                        onOpenProject(proj.slug);
                      }
                    }}
                    style={{
                      position: "absolute",
                      top: 0,
                      left: 0,
                      width: "100%",
                      height: vRow.size,
                      transform: `translateY(${vRow.start}px)`,
                      display: "grid",
                      gridTemplateColumns:
                        "minmax(220px, 2.2fr) 130px 120px 110px 120px 130px 150px",
                      gap: 12,
                      alignItems: "center",
                      padding: "0 20px",
                      borderBottom: "1px solid var(--border-row)",
                      cursor: "pointer",
                      background: "transparent",
                    }}
                    className="cc-table-row"
                  >
                    <div style={{ display: "flex", alignItems: "center", gap: 10, minWidth: 0 }}>
                      <span
                        aria-hidden="true"
                        style={{
                          width: 9,
                          height: 9,
                          borderRadius: "50%",
                          background: dotColor,
                          flexShrink: 0,
                        }}
                      />
                      <div style={{ minWidth: 0 }}>
                        <div
                          style={{
                            fontSize: 13,
                            fontWeight: 600,
                            color: "var(--text-strong)",
                            overflow: "hidden",
                            textOverflow: "ellipsis",
                            whiteSpace: "nowrap",
                          }}
                        >
                          {proj.name}
                        </div>
                        <div
                          style={{
                            display: "flex",
                            alignItems: "center",
                            gap: 5,
                            minWidth: 0,
                          }}
                        >
                          <span
                            className="font-mono"
                            style={{
                              minWidth: 0,
                              overflow: "hidden",
                              textOverflow: "ellipsis",
                              whiteSpace: "nowrap",
                              fontSize: 11,
                              color: "var(--text-dim)",
                            }}
                          >
                            {proj.slug}
                            {proj.subpath ? ` · ${proj.subpath}` : ""}
                          </span>
                          {integrationLabel && (
                            <span
                              className="cc-chip"
                              data-testid={`project-overview-integration-${proj.slug}`}
                              title={proj.scm_repo_full_name ?? integrationLabel}
                              style={{
                                flexShrink: 0,
                                padding: "1px 5px",
                                fontSize: 9.5,
                              }}
                            >
                              {integrationLabel}
                            </span>
                          )}
                        </div>
                      </div>
                    </div>

                    <div
                      className="font-mono"
                      style={{
                        fontSize: 11.5,
                        color: "var(--text-secondary)",
                        display: "inline-flex",
                        alignItems: "center",
                        gap: 5,
                      }}
                    >
                      <GitBranch size={12} style={{ color: "var(--text-dim)" }} />
                      {proj.default_branch}
                    </div>

                    <div>
                      {isClean ? (
                        <span
                          className="cc-badge"
                          style={{
                            background: "var(--st-fixed-bg)",
                            color: "var(--st-fixed-fg)",
                          }}
                        >
                          <CheckCircle2 size={11} /> Sain
                        </span>
                      ) : critCount > 0 ? (
                        <span
                          className="cc-badge"
                          style={{
                            background: "var(--sev-critical-bg)",
                            color: "var(--sev-critical-fg)",
                            borderColor: "var(--sev-critical-bd)",
                          }}
                        >
                          <ShieldAlert size={11} /> Critique
                        </span>
                      ) : (
                        <span
                          className="cc-badge"
                          style={{
                            background: "var(--sev-high-bg)",
                            color: "var(--sev-high-fg)",
                            borderColor: "var(--sev-high-bd)",
                          }}
                        >
                          Vulnérable
                        </span>
                      )}
                    </div>

                    <div
                      className="font-mono"
                      style={{
                        fontSize: 13,
                        fontWeight: 700,
                        color: critCount > 0 ? "var(--sev-critical-fg)" : "var(--text-dim)",
                      }}
                    >
                      {critCount}
                    </div>

                    <div
                      className="font-mono"
                      style={{
                        fontSize: 13,
                        fontWeight: 700,
                        color: openCount > 0 ? "var(--text-strong)" : "var(--text-dim)",
                      }}
                    >
                      {openCount}
                    </div>

                    <div>
                      <span
                        className="cc-badge"
                        style={{
                          background: "var(--st-suppressed-bg)",
                          color: "var(--st-suppressed-fg)",
                        }}
                        title={`Security Gate effectif : ${securityGateLabel}`}
                      >
                        {securityGateLabel}
                      </span>
                    </div>

                    <div style={{ textAlign: "right" }}>
                      <span
                        style={{
                          fontSize: 12,
                          fontWeight: 600,
                          color: "var(--accent-border)",
                          display: "inline-flex",
                          alignItems: "center",
                          gap: 4,
                        }}
                      >
                        Voir les alertes <ArrowRight size={12} />
                      </span>
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </div>
      </main>
    </div>
  );
}
