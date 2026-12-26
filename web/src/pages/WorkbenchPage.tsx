import { useEffect, useRef, useState } from "react";
import { skipToken, useInfiniteQuery, useQuery } from "@tanstack/react-query";
import { ArrowLeft, ChevronDown, ChevronUp, Filter, RotateCcw, X } from "lucide-react";

import { api } from "../api/client";
import type {
  AlertBucketCounts,
  AlertBucketFilter,
  AlertPillar,
  AuthMeResponse,
  Organization,
  ProjectResponse,
  QualityGateSeverity,
} from "../types/domain";
import { AlertInspector } from "../components/AlertInspector";
import { AlertsTable } from "../components/AlertsTable";
import { QualityGateBadge } from "../components/Badges";
import { ALL_GIT_REFERENCES, GitReferenceSelector } from "../components/GitReferenceSelector";
import { HeaderSearch } from "../components/HeaderSearch";
import type { AppView, ProjectRiskSummary } from "../components/LeftRail";
import { LeftRail } from "../components/LeftRail";
import { ProjectDependenciesPanel } from "../components/ProjectDependenciesPanel";
import { ProjectGitReferencesInventory } from "../components/ProjectGitReferencesInventory";
import { ProjectScanJobsPanel } from "../components/ProjectScanJobsPanel";
import { ProjectViewNavigation } from "../components/ProjectViewNavigation";
import {
  DependencyVulnerabilityPrototypeSwitcher,
} from "../components/DependencyVulnerabilityPrototypeSwitcher";
import {
  readDependencyPrototypeVariant,
  type DependencyPrototypeVariant,
} from "../components/dependencyVulnerabilityPrototypeState";

export interface WorkbenchPageProps {
  me: AuthMeResponse;
  organizations: Organization[];
  selectedOrg: Organization;
  onSelectOrg: (slug: string) => void;
  projects: ProjectResponse[];
  projectRisks: Record<string, ProjectRiskSummary>;
  selectedProject: string | null;
  onSelectProject: (slug: string | null) => void;
  scopeMode: "global" | "pr";
  prNumber: number | null;
  onChangeScope: (mode: "global" | "pr", prNumber: number | null) => void;
  gitRef: string | null;
  onSelectGitRef: (ref: string) => void;
  onResolveGitRef: (ref: string) => void;
  bucket: AlertBucketFilter;
  onSelectBucket: (bucket: AlertBucketFilter) => void;
  selectedAlertId: string | null;
  onSelectAlert: (alertId: string | null) => void;
  deepLinkAlertId?: string | null;
  projectView: ProjectView;
  onSelectProjectView: (view: ProjectView) => void;
  activeView: AppView;
  onNavigate: (view: AppView) => void;
  theme: "dark" | "light";
  onToggleTheme: () => void;
  onLogout: () => void;
}

const BUCKET_FILTERS: { id: AlertBucketFilter; label: string }[] = [
  { id: "open", label: "Open" },
  { id: "suppressed", label: "SuppressedInCode" },
  { id: "triaged", label: "Triées" },
  { id: "fixed", label: "Fixed" },
  { id: "all", label: "Toutes" },
];

const PILLARS: { id: AlertPillar | "all"; label: string }[] = [
  { id: "all", label: "Tous" },
  { id: "sast", label: "SAST" },
  { id: "sca", label: "SCA" },
  { id: "secrets", label: "Secrets" },
];

const SEVERITIES: { id: QualityGateSeverity | "all"; label: string }[] = [
  { id: "all", label: "Toutes" },
  { id: "critical", label: "CRITICAL" },
  { id: "high", label: "HIGH" },
  { id: "medium", label: "MEDIUM" },
  { id: "low", label: "LOW" },
];

export type ProjectView = "alerts" | "dependencies" | "server-scans" | "git-references";

const EMPTY_COUNTS: AlertBucketCounts = {
  open: 0,
  suppressed: 0,
  triaged: 0,
  fixed: 0,
  all: 0,
};

export function WorkbenchPage({
  me,
  organizations,
  selectedOrg,
  onSelectOrg,
  projects,
  projectRisks,
  selectedProject,
  onSelectProject,
  scopeMode,
  prNumber,
  onChangeScope,
  gitRef,
  onSelectGitRef,
  onResolveGitRef,
  bucket,
  onSelectBucket,
  selectedAlertId,
  onSelectAlert,
  deepLinkAlertId = null,
  projectView,
  onSelectProjectView,
  activeView,
  onNavigate,
  theme,
  onToggleTheme,
  onLogout,
}: WorkbenchPageProps) {
  const [pillar, setPillar] = useState<AlertPillar | "all">("all");
  const [severity, setSeverity] = useState<QualityGateSeverity | "all">("all");
  const [search, setSearch] = useState("");
  const [dependencyPrototypeVariant, setDependencyPrototypeVariant] =
    useState<DependencyPrototypeVariant | null>(readDependencyPrototypeVariant);
  const [filtersOpen, setFiltersOpen] = useState(
    () => !window.matchMedia("(max-width: 640px)").matches,
  );
  const expandedDeepLinkRef = useRef<string | null>(null);
  const mainRef = useRef<HTMLElement>(null);
  const selectedRowRef = useRef<HTMLDivElement>(null);
  const returnFocusRef = useRef<HTMLElement | null>(null);

  const projectForRefs = scopeMode === "global" ? selectedProject : null;
  const referenceProject = projectForRefs
    ? projects.find((project) => project.slug === projectForRefs) ?? null
    : null;
  const refsQuery = useInfiniteQuery({
    queryKey: ["project-git-refs", selectedOrg.slug, projectForRefs],
    queryFn: projectForRefs
      ? ({ pageParam }) => api.listScannedGitRefs(selectedOrg.slug, projectForRefs, pageParam)
      : skipToken,
    initialPageParam: 0,
    getNextPageParam: (last) =>
      last.offset + last.items.length < last.total ? last.offset + last.items.length : undefined,
  });
  const linkedAlertQuery = useQuery({
    queryKey: ["alert-detail", deepLinkAlertId],
    queryFn:
      projectForRefs && deepLinkAlertId && !gitRef
        ? () => api.getAlert(deepLinkAlertId)
        : skipToken,
  });
  const refsPage = refsQuery.data?.pages[0];
  const refs = refsQuery.data?.pages.flatMap((page) => page.items) ?? [];
  const defaultProjectRef =
    refsPage?.default_ref ??
    (referenceProject ? `refs/heads/${referenceProject.default_branch}` : null);
  let effectiveGitRef = projectForRefs ? gitRef : null;
  if (projectForRefs && !effectiveGitRef) {
    if (deepLinkAlertId && linkedAlertQuery.data) {
      const alert = linkedAlertQuery.data;
      const isSameProject = alert.organization_id === selectedOrg.id &&
        (alert.project_slug === projectForRefs || alert.project_id === projectForRefs);
      effectiveGitRef = isSameProject
        ? alert.git_ref ?? defaultProjectRef ?? ALL_GIT_REFERENCES
        : defaultProjectRef;
    } else if (!deepLinkAlertId || linkedAlertQuery.isError) {
      effectiveGitRef = defaultProjectRef;
    }
  }
  const scopedRef = effectiveGitRef === ALL_GIT_REFERENCES ? null : effectiveGitRef;
  const awaitingRef = Boolean(
    projectForRefs && !effectiveGitRef &&
      (!refsPage || (deepLinkAlertId && linkedAlertQuery.isPending)),
  );
  const noScannedRefs = !effectiveGitRef && refsPage?.total === 0;
  const canLoadAlerts = !awaitingRef && !noScannedRefs;

  useEffect(() => {
    if (!gitRef && effectiveGitRef) onResolveGitRef(effectiveGitRef);
  }, [effectiveGitRef, gitRef, onResolveGitRef]);

  const alertsQuery = useQuery({
    queryKey: [
      "alerts",
      selectedOrg.slug,
      selectedProject,
      scopedRef,
      scopeMode,
      prNumber,
      pillar,
      severity,
      bucket,
      search.trim(),
    ],
    queryFn: () =>
      api.listOrgAlerts(selectedOrg.slug, {
        project: selectedProject,
        ref: scopedRef,
        pr_number: scopeMode === "pr" ? prNumber : null,
        pillar: pillar === "all" ? null : pillar,
        severity: severity === "all" ? null : severity,
        bucket,
        q: search.trim() || null,
        limit: 200,
        offset: 0,
      }),
    enabled: canLoadAlerts,
  });

  const alerts = canLoadAlerts ? alertsQuery.data : undefined;
  const items = alerts?.items ?? [];
  const bucketCounts = alerts?.bucket_counts ?? EMPTY_COUNTS;
  const qualityGate = alerts?.quality_gate;

  // Preserve deep-linked `?alert=<id>` (switching to `all` bucket if it is triaged/suppressed/fixed)
  // and keep an open inspector anchored on a visible row during normal filtering.
  const showDependencies =
    projectView === "dependencies" && selectedProject !== null && scopeMode === "global";
  const showServerScans =
    projectView === "server-scans" && selectedProject !== null && scopeMode === "global";
  const showGitReferences =
    projectView === "git-references" && selectedProject !== null && scopeMode === "global";
  const showAlertInspector =
    Boolean(selectedAlertId) &&
    !(showDependencies && dependencyPrototypeVariant !== null && dependencyPrototypeVariant !== "a");

  function changeDependencyPrototypeVariant(variant: DependencyPrototypeVariant) {
    const url = new URL(window.location.href);
    url.searchParams.set("variant", variant);
    window.history.replaceState(
      window.history.state,
      "",
      `${url.pathname}${url.search}${url.hash}`,
    );
    setDependencyPrototypeVariant(variant);
    if (variant !== "a" && selectedAlertId) onSelectAlert(null);
  }

  useEffect(() => {
    // The dependency tree may open an alert that the current list filters hide.
    if (showDependencies || showServerScans || showGitReferences) return;
    if (selectedAlertId === null) {
      expandedDeepLinkRef.current = null;
      return;
    }
    if (!alerts || items.some((item) => item.id === selectedAlertId)) {
      return;
    }
    if (selectedAlertId === deepLinkAlertId) {
      if (bucket !== "all" && expandedDeepLinkRef.current !== selectedAlertId) {
        expandedDeepLinkRef.current = selectedAlertId;
        onSelectBucket("all");
      }
      return;
    }
    if (items.length > 0) {
      onSelectAlert(items[0].id);
    }
  }, [
    alerts,
    items,
    selectedAlertId,
    deepLinkAlertId,
    bucket,
    onSelectBucket,
    onSelectAlert,
    showDependencies,
    showServerScans,
    showGitReferences,
  ]);

  useEffect(() => {
    if (selectedAlertId === null && returnFocusRef.current) {
      const target = returnFocusRef.current;
      returnFocusRef.current = null;
      (target.isConnected ? target : mainRef.current)?.focus();
    }
  }, [selectedAlertId]);

  function closeInspector() {
    returnFocusRef.current = selectedRowRef.current ?? mainRef.current;
    onSelectAlert(null);
  }

  const activeFilterCount =
    (pillar !== "all" ? 1 : 0) +
    (severity !== "all" ? 1 : 0) +
    (bucket !== "open" ? 1 : 0) +
    (search.trim() !== "" ? 1 : 0);
  const hasActiveFilters = activeFilterCount > 0;
  const activeProjectObj = selectedProject
    ? projects.find((p) => p.slug === selectedProject)
    : null;

  const pageTitle =
    scopeMode === "pr" && prNumber
      ? `Delta PR #${prNumber}`
      : activeProjectObj
        ? activeProjectObj.name
        : "Toutes les alertes";

  const scopeSubtitle =
    scopeMode === "pr" && prNumber
      ? `${activeProjectObj ? `${activeProjectObj.name} · ` : ""}Comparaison avec la branche cible`
      : activeProjectObj
        ? activeProjectObj.subpath
        : `${projects.length} projet(s) · SAST, SCA & Secrets`;

  return (
    <div
      className={showAlertInspector ? "cc-shell cc-shell-with-inspector" : "cc-shell"}
      data-testid="command-center-workbench"
    >
      {/* Zone 1: Fixed Left Rail */}
      <LeftRail
        me={me}
        organizations={organizations}
        selectedOrg={selectedOrg}
        onSelectOrg={onSelectOrg}
        projects={projects}
        projectRisks={projectRisks}
        selectedProject={selectedProject}
        onSelectProject={onSelectProject}
        scopeMode={scopeMode}
        prNumber={prNumber}
        onChangeScope={onChangeScope}
        qualityGate={qualityGate}
        activeView={activeView}
        onNavigate={onNavigate}
        theme={theme}
        onToggleTheme={onToggleTheme}
        onLogout={onLogout}
      />

      {/* Zone 2: Dense Central Workbench */}
      <main
        ref={mainRef}
        tabIndex={-1}
        style={{
          display: "flex",
          flexDirection: "column",
          minWidth: 0,
          // Project data views may exceed the viewport on narrow screens.
          overflow: showDependencies || showServerScans ? "auto" : "hidden",
        }}
      >
        {/* Global Top Header: Title + Searchbar + Security Gate */}
        <header
          style={{
            padding: "10px 16px",
            borderBottom: "1px solid var(--border-subtle)",
            background: "var(--bg-topbar)",
            display: "flex",
            flexWrap: "wrap",
            alignItems: "center",
            justifyContent: "space-between",
            gap: 12,
          }}
        >
          <div style={{ display: "flex", alignItems: "center", gap: 10, minWidth: 0 }}>
            {activeProjectObj && scopeMode !== "pr" && (
              <button
                type="button"
                className="cc-btn"
                data-testid="back-to-projects-btn"
                onClick={() => onNavigate({ kind: "projects" })}
                style={{ padding: "4px 8px", fontSize: 12 }}
              >
                <ArrowLeft size={13} /> Projets
              </button>
            )}
            <div style={{ minWidth: 0 }}>
              <div style={{ display: "flex", alignItems: "baseline", gap: 8, flexWrap: "wrap" }}>
                <h1
                  style={{
                    margin: 0,
                    fontSize: 15,
                    fontWeight: 700,
                    color: "var(--text-strong)",
                  }}
                >
                  {pageTitle}
                </h1>
                <span style={{ fontSize: 12, color: "var(--text-muted)" }}>
                  {alerts?.total ?? items.length} alerte(s)
                  {scopeSubtitle && ` · ${scopeSubtitle}`}
                </span>
              </div>
            </div>
          </div>

          <HeaderSearch
            value={search}
            onChange={setSearch}
            projects={projects}
            projectRisks={projectRisks}
            onJumpToProject={(slug) => {
              onSelectProject(slug);
              onChangeScope("global", null);
              onNavigate({ kind: "workbench" });
            }}
            onOpenProjectsDirectory={() => onNavigate({ kind: "projects" })}
            testId="workbench-search-input"
          />

          <div
            data-testid="quality-gate-bar"
            style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}
          >
            <span style={{ fontSize: 12, color: "var(--text-muted)" }}>
              Security Gate
              {qualityGate?.pr_number ? ` PR #${qualityGate.pr_number}` : ""}
              {qualityGate
                ? ` · ${qualityGate.gate_name ?? `≥ ${qualityGate.min_severity.toUpperCase()}`}`
                : ""} :
            </span>
            {qualityGate ? (
              <QualityGateBadge
                status={qualityGate.status}
                blockingAlerts={qualityGate.blocking_alerts}
              />
            ) : (
              <QualityGateBadge status="pending" />
            )}
            {qualityGate?.latest_commit_sha && (
              <span
                className="font-mono"
                style={{ fontSize: 11, color: "var(--text-dim)" }}
                title={qualityGate.latest_commit_sha}
              >
                @{qualityGate.latest_commit_sha.slice(0, 7)}
              </span>
            )}
          </div>
        </header>

        <div
          className={`cc-project-content ${
            activeProjectObj && scopeMode === "global" ? "cc-project-content-with-nav" : ""
          }`}
        >
          {activeProjectObj && scopeMode === "global" && (
            <ProjectViewNavigation
              current={projectView}
              openAlerts={bucketCounts.open}
              onChange={onSelectProjectView}
              referenceControl={
                projectForRefs ? (
                  <>
                    {refsQuery.isError && (
                      <span role="alert">Impossible de charger les références Git.</span>
                    )}
                    {refsPage ? (
                      <GitReferenceSelector
                        references={refs}
                        availableBranches={
                          referenceProject?.tracked_branches.map((branch) => branch.name) ?? []
                        }
                        defaultBranch={referenceProject?.default_branch}
                        value={effectiveGitRef ?? ALL_GIT_REFERENCES}
                        onChange={onSelectGitRef}
                        hasMore={refsQuery.hasNextPage}
                        isLoadingMore={refsQuery.isFetchingNextPage}
                        onLoadMore={() => void refsQuery.fetchNextPage()}
                      />
                    ) : refsQuery.isPending ? (
                      <span role="status">Chargement des références Git…</span>
                    ) : null}
                  </>
                ) : null
              }
            />
          )}
          <div className="cc-project-content-main">
            {showServerScans && activeProjectObj ? (
              <ProjectScanJobsPanel
                key={activeProjectObj.id}
                me={me}
                organization={selectedOrg}
                project={activeProjectObj}
                onSelectGitRef={onSelectGitRef}
              />
            ) : showDependencies && activeProjectObj ? (
              <ProjectDependenciesPanel
                key={`${activeProjectObj.id}:${scopedRef ?? ""}`}
                organization={selectedOrg}
                project={activeProjectObj}
                gitRef={scopedRef}
                prototypeVariant={dependencyPrototypeVariant}
                onOpenAlert={onSelectAlert}
              />
            ) : showGitReferences && activeProjectObj ? (
              <ProjectGitReferencesInventory
                key={activeProjectObj.id}
                me={me}
                organization={selectedOrg}
                project={activeProjectObj}
                activeGitRef={effectiveGitRef}
                onSelectGitRef={onSelectGitRef}
              />
            ) : (
              <>
                {/* Dedicated Collapsible "Filtres" Section: Status + Pillar + Severity + Project */}
                <section
                  data-testid="workbench-filters-section"
                  style={{
                    borderBottom: "1px solid var(--border-subtle)",
                    background: "var(--bg-canvas)",
                    padding: "8px 16px",
                  }}
                >
                  <div
                    style={{
                      display: "flex",
                      alignItems: "center",
                      justifyContent: "space-between",
                      gap: 8,
                    }}
                  >
                    <button
                      type="button"
                      data-testid="toggle-filters-btn"
                      onClick={() => setFiltersOpen((v) => !v)}
                      style={{
                        background: "transparent",
                        border: "none",
                        color: "var(--text-secondary)",
                        fontSize: 11.5,
                        fontWeight: 700,
                        textTransform: "uppercase",
                        letterSpacing: "0.06em",
                        display: "inline-flex",
                        alignItems: "center",
                        gap: 6,
                        padding: "2px 0",
                      }}
                    >
                      <Filter size={12} />
                      Filtres
                      {activeFilterCount > 0 && (
                        <span
                          style={{
                            fontSize: 10.5,
                            background: "var(--accent)",
                            color: "#fff",
                            padding: "0 6px",
                            borderRadius: 999,
                          }}
                        >
                          {activeFilterCount}
                        </span>
                      )}
                      {filtersOpen ? <ChevronUp size={13} /> : <ChevronDown size={13} />}
                    </button>

                    <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                      {activeProjectObj && (
                        <span
                          className="cc-badge"
                          style={{
                            background: "var(--bg-surface)",
                            color: "var(--text-secondary)",
                            borderColor: "var(--border-strong)",
                            gap: 5,
                          }}
                        >
                          Projet : {activeProjectObj.name}
                          <button
                            type="button"
                            aria-label="Retirer le filtre projet"
                            onClick={() => onSelectProject(null)}
                            style={{
                              background: "transparent",
                              border: "none",
                              color: "var(--text-dim)",
                              padding: 0,
                              display: "inline-flex",
                            }}
                          >
                            <X size={11} />
                          </button>
                        </span>
                      )}

                      {hasActiveFilters && (
                        <button
                          type="button"
                          className="cc-btn"
                          data-testid="reset-filters-btn"
                          onClick={() => {
                            setPillar("all");
                            setSeverity("all");
                            onSelectBucket("open");
                            setSearch("");
                          }}
                          style={{ padding: "3px 8px", fontSize: 11.5 }}
                        >
                          <RotateCcw size={11} /> Réinitialiser
                        </button>
                      )}
                    </div>
                  </div>

                  {filtersOpen && (
                    <div
                      style={{
                        display: "flex",
                        flexDirection: "column",
                        gap: 7,
                        marginTop: 8,
                        paddingTop: 8,
                        borderTop: "1px solid var(--border-row)",
                      }}
                    >
                      {/* Row 1: Statut */}
                      <div style={{ display: "flex", alignItems: "center", flexWrap: "wrap", gap: 6 }}>
                        <FilterGroupLabel>Statut</FilterGroupLabel>
                        {BUCKET_FILTERS.map((item) => {
                          const count = bucketCounts[item.id];
                          const isActive = bucket === item.id;
                          return (
                            <button
                              key={item.id}
                              type="button"
                              data-testid={`bucket-nav-${item.id}`}
                              className={`cc-chip ${isActive ? "cc-chip-active" : ""}`}
                              onClick={() => onSelectBucket(item.id)}
                              style={{ display: "inline-flex", alignItems: "center", gap: 6 }}
                            >
                              <span>{item.label}</span>
                              <span
                                data-testid={`bucket-count-${item.id}`}
                                style={{
                                  fontSize: 10.5,
                                  opacity: isActive ? 0.95 : 0.75,
                                  fontVariantNumeric: "tabular-nums",
                                }}
                              >
                                {count}
                              </span>
                            </button>
                          );
                        })}
                      </div>

                      {/* Row 2: Pilier + Sévérité */}
                      <div style={{ display: "flex", alignItems: "center", flexWrap: "wrap", gap: 6 }}>
                        <FilterGroupLabel>Pilier</FilterGroupLabel>
                        {PILLARS.map((p) => (
                          <button
                            key={p.id}
                            type="button"
                            data-testid={`filter-pillar-${p.id}`}
                            className={`cc-chip ${pillar === p.id ? "cc-chip-active" : ""}`}
                            onClick={() => setPillar(p.id)}
                          >
                            {p.label}
                          </button>
                        ))}

                        <span
                          aria-hidden="true"
                          style={{
                            width: 1,
                            height: 18,
                            background: "var(--border-subtle)",
                            margin: "0 6px",
                          }}
                        />

                        <FilterGroupLabel>Sévérité</FilterGroupLabel>
                        {SEVERITIES.map((s) => (
                          <button
                            key={s.id}
                            type="button"
                            data-testid={`filter-severity-${s.id}`}
                            className={`cc-chip ${severity === s.id ? "cc-chip-active" : ""}`}
                            onClick={() => setSeverity(s.id)}
                          >
                            {s.label}
                          </button>
                        ))}
                      </div>
                    </div>
                  )}
                </section>

                {/* Virtualized Dense Table */}
                {canLoadAlerts && alertsQuery.isError ? (
                  <div className="cc-ref-bar" role="alert">Impossible de charger les alertes de ce périmètre.</div>
                ) : !awaitingRef || !refsQuery.isError ? (
                  <AlertsTable
                    alerts={items}
                    selectedAlertId={selectedAlertId}
                    selectedRowRef={selectedRowRef}
                    onSelectAlert={onSelectAlert}
                    isLoading={alertsQuery.isLoading || awaitingRef}
                    showGitRef={scopedRef === null && scopeMode !== "pr"}
                  />
                ) : null}
              </>
            )}
          </div>
        </div>
      </main>

      {showAlertInspector && selectedAlertId && (
        <AlertInspector
          me={me}
          organization={selectedOrg}
          alertId={selectedAlertId}
          onClose={closeInspector}
        />
      )}
      {showDependencies && dependencyPrototypeVariant && (
        <DependencyVulnerabilityPrototypeSwitcher
          variant={dependencyPrototypeVariant}
          onChange={changeDependencyPrototypeVariant}
        />
      )}
    </div>
  );
}

function FilterGroupLabel({ children }: { children: string }) {
  return (
    <span
      style={{
        fontSize: 10.5,
        fontWeight: 700,
        color: "var(--text-dim)",
        textTransform: "uppercase",
        letterSpacing: "0.05em",
        minWidth: 56,
      }}
    >
      {children}
    </span>
  );
}
