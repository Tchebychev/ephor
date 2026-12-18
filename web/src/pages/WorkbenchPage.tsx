import { useEffect, useRef, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { RotateCcw, Search } from "lucide-react";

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
import type { AppView, ProjectRiskSummary } from "../components/LeftRail";
import { LeftRail } from "../components/LeftRail";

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
  bucket: AlertBucketFilter;
  onSelectBucket: (bucket: AlertBucketFilter) => void;
  selectedAlertId: string | null;
  onSelectAlert: (alertId: string | null) => void;
  deepLinkAlertId?: string | null;
  activeView: AppView;
  onNavigate: (view: AppView) => void;
  theme: "dark" | "light";
  onToggleTheme: () => void;
  onLogout: () => void;
}

const PILLARS: { id: AlertPillar | "all"; label: string }[] = [
  { id: "all", label: "Tous piliers" },
  { id: "sast", label: "SAST" },
  { id: "sca", label: "SCA" },
  { id: "secrets", label: "Secrets" },
];

const SEVERITIES: { id: QualityGateSeverity | "all"; label: string }[] = [
  { id: "all", label: "Toutes sév." },
  { id: "critical", label: "CRITICAL" },
  { id: "high", label: "HIGH" },
  { id: "medium", label: "MEDIUM" },
  { id: "low", label: "LOW" },
];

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
  bucket,
  onSelectBucket,
  selectedAlertId,
  onSelectAlert,
  deepLinkAlertId = null,
  activeView,
  onNavigate,
  theme,
  onToggleTheme,
  onLogout,
}: WorkbenchPageProps) {
  const [pillar, setPillar] = useState<AlertPillar | "all">("all");
  const [severity, setSeverity] = useState<QualityGateSeverity | "all">("all");
  const [search, setSearch] = useState("");
  const expandedDeepLinkRef = useRef<string | null>(null);

  const alertsQuery = useQuery({
    queryKey: [
      "alerts",
      selectedOrg.slug,
      selectedProject,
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
        pr_number: scopeMode === "pr" ? prNumber : null,
        pillar: pillar === "all" ? null : pillar,
        severity: severity === "all" ? null : severity,
        bucket,
        q: search.trim() || null,
        limit: 200,
        offset: 0,
      }),
  });

  const items = alertsQuery.data?.items ?? [];
  const bucketCounts = alertsQuery.data?.bucket_counts ?? EMPTY_COUNTS;
  const qualityGate = alertsQuery.data?.quality_gate;

  // Preserve deep-linked `?alert=<id>` (switching to `all` bucket if it is triaged/suppressed/fixed)
  // while keeping the inspector anchored on a visible row during normal filtering.
  useEffect(() => {
    if (!alertsQuery.isSuccess) {
      return;
    }
    if (
      selectedAlertId &&
      selectedAlertId === deepLinkAlertId &&
      !items.some((item) => item.id === selectedAlertId) &&
      bucket !== "all" &&
      expandedDeepLinkRef.current !== selectedAlertId
    ) {
      expandedDeepLinkRef.current = selectedAlertId;
      onSelectBucket("all");
      return;
    }
    if (items.length === 0) {
      return;
    }
    if (!selectedAlertId || !items.some((item) => item.id === selectedAlertId)) {
      if (selectedAlertId && selectedAlertId === deepLinkAlertId && bucket !== "all") {
        return;
      }
      onSelectAlert(items[0].id);
    }
  }, [
    alertsQuery.isSuccess,
    items,
    selectedAlertId,
    deepLinkAlertId,
    bucket,
    onSelectBucket,
    onSelectAlert,
  ]);

  const hasActiveFilters = pillar !== "all" || severity !== "all" || search.trim() !== "";
  const activeProjectObj = selectedProject
    ? projects.find((p) => p.slug === selectedProject)
    : null;

  const scopeSubtitle =
    scopeMode === "pr" && prNumber
      ? `Delta PR/MR #${prNumber}${activeProjectObj ? ` · ${activeProjectObj.name}` : ""}`
      : activeProjectObj
        ? `${activeProjectObj.name} · branche ${activeProjectObj.default_branch}`
        : `${projects.length} projet(s) · TrackedBranch`;

  return (
    <div className="cc-shell" data-testid="command-center-workbench">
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
        bucket={bucket}
        onSelectBucket={onSelectBucket}
        bucketCounts={bucketCounts}
        qualityGate={qualityGate}
        activeView={activeView}
        onNavigate={onNavigate}
        theme={theme}
        onToggleTheme={onToggleTheme}
        onLogout={onLogout}
      />

      {/* Zone 2: Dense Central Workbench */}
      <main
        style={{
          display: "flex",
          flexDirection: "column",
          minWidth: 0,
          overflow: "hidden",
        }}
      >
        {/* Top Status Bar with Quality Gate */}
        <header
          style={{
            padding: "11px 16px",
            borderBottom: "1px solid var(--border-subtle)",
            background: "var(--bg-topbar)",
            display: "flex",
            flexWrap: "wrap",
            alignItems: "center",
            justifyContent: "space-between",
            gap: 10,
          }}
        >
          <div style={{ display: "flex", alignItems: "baseline", gap: 10, flexWrap: "wrap" }}>
            <h1 style={{ margin: 0, fontSize: 15, fontWeight: 700, color: "var(--text-strong)" }}>
              Triage Workbench
            </h1>
            <span style={{ fontSize: 12, color: "var(--text-muted)" }}>
              {alertsQuery.data?.total ?? items.length} Alert(s) · {scopeSubtitle}
            </span>
          </div>

          <div
            data-testid="quality-gate-bar"
            style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}
          >
            <span style={{ fontSize: 12, color: "var(--text-muted)" }}>
              Quality Gate
              {qualityGate?.pr_number ? ` PR #${qualityGate.pr_number}` : ""}
              {qualityGate ? ` (≥ ${qualityGate.min_severity.toUpperCase()})` : ""} :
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

        {/* Filter Bar: Instant Search + Pillar Pills + Severity Pills */}
        <div
          style={{
            padding: "9px 16px",
            borderBottom: "1px solid var(--border-subtle)",
            display: "flex",
            flexWrap: "wrap",
            gap: 7,
            alignItems: "center",
            background: "var(--bg-canvas)",
          }}
        >
          <div style={{ position: "relative", display: "inline-flex", alignItems: "center" }}>
            <Search
              size={13}
              style={{
                position: "absolute",
                left: 9,
                color: "var(--text-dim)",
                pointerEvents: "none",
              }}
            />
            <input
              type="search"
              className="cc-input"
              data-testid="workbench-search-input"
              placeholder="Filtrer règle, fichier, CVE/CWE…"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              style={{ paddingLeft: 28, minWidth: 215, fontSize: 12 }}
            />
          </div>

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
            style={{ width: 1, height: 18, background: "var(--border-subtle)", margin: "0 2px" }}
          />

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

          {hasActiveFilters && (
            <button
              type="button"
              className="cc-btn"
              data-testid="reset-filters-btn"
              onClick={() => {
                setPillar("all");
                setSeverity("all");
                setSearch("");
              }}
              style={{ padding: "4px 8px", fontSize: 11.5 }}
            >
              <RotateCcw size={12} /> Réinitialiser
            </button>
          )}
        </div>

        {/* Virtualized Dense Table */}
        <AlertsTable
          alerts={items}
          selectedAlertId={selectedAlertId}
          onSelectAlert={onSelectAlert}
          isLoading={alertsQuery.isLoading}
        />
      </main>

      {/* Zone 3: Always-Open Right Inspector */}
      <AlertInspector me={me} organization={selectedOrg} alertId={selectedAlertId} />
    </div>
  );
}
