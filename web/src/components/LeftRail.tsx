import { useMemo, useState } from "react";
import {
  ChevronDown,
  ChevronUp,
  GitPullRequest,
  Globe,
  LogOut,
  Moon,
  Search,
  ShieldCheck,
  Sun,
  X,
} from "lucide-react";

import { ADMIN_CATEGORIES, ADMIN_TABS } from "../extensions/registry";
import type {
  AlertBucketCounts,
  AlertBucketFilter,
  AuthMeResponse,
  Organization,
  ProjectResponse,
  QualityGateOverview,
} from "../types/domain";
import { highestRoleInOrg, roleLabel, roleSatisfies } from "../types/domain";
import { QualityGateBadge } from "./Badges";

export type AppView =
  | { kind: "workbench" }
  | { kind: "admin"; tabId: string };

export interface ProjectRiskSummary {
  openCount: number;
  hasCritical: boolean;
}

export interface LeftRailProps {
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
  bucketCounts: AlertBucketCounts;
  qualityGate: QualityGateOverview | null | undefined;
  activeView: AppView;
  onNavigate: (view: AppView) => void;
  theme: "dark" | "light";
  onToggleTheme: () => void;
  onLogout: () => void;
}

const BUCKET_ITEMS: { id: AlertBucketFilter; label: string }[] = [
  { id: "open", label: "Open (Actives)" },
  { id: "suppressed", label: "SuppressedInCode" },
  { id: "triaged", label: "Triées (FP / Risk / Mit.)" },
  { id: "fixed", label: "Fixed" },
  { id: "all", label: "Toutes" },
];

const MAX_COLLAPSED_PROJECTS = 8;
const MAX_SEARCH_RESULTS = 50;

export function LeftRail({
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
  bucketCounts,
  qualityGate,
  activeView,
  onNavigate,
  theme,
  onToggleTheme,
  onLogout,
}: LeftRailProps) {
  const [prDraft, setPrDraft] = useState<string>(prNumber ? String(prNumber) : "");
  const [projectSearch, setProjectSearch] = useState<string>("");
  const [showAllProjects, setShowAllProjects] = useState<boolean>(false);
  const userRole = highestRoleInOrg(me, selectedOrg);

  const visibleAdminTabs = ADMIN_TABS.filter((tab) => roleSatisfies(userRole, tab.minRole));

  const totalOpenAcrossProjects = Object.values(projectRisks).reduce(
    (sum, item) => sum + item.openCount,
    0,
  );

  // Sort by risk descending (critical -> open count -> name), filter by search, and bound height/count.
  const { displayedProjects, totalMatchingProjects, hasMoreHidden } = useMemo(() => {
    const sorted = [...projects].sort((a, b) => {
      const ra = projectRisks[a.slug] ?? { openCount: 0, hasCritical: false };
      const rb = projectRisks[b.slug] ?? { openCount: 0, hasCritical: false };
      if (ra.hasCritical !== rb.hasCritical) return ra.hasCritical ? -1 : 1;
      if (ra.openCount !== rb.openCount) return rb.openCount - ra.openCount;
      return a.name.localeCompare(b.name);
    });

    const q = projectSearch.trim().toLowerCase();
    const matching = q
      ? sorted.filter(
          (p) =>
            p.name.toLowerCase().includes(q) ||
            p.slug.toLowerCase().includes(q) ||
            (p.subpath ?? "").toLowerCase().includes(q),
        )
      : sorted;

    if (q) {
      const sliced = matching.slice(0, MAX_SEARCH_RESULTS);
      return {
        displayedProjects: sliced,
        totalMatchingProjects: matching.length,
        hasMoreHidden: matching.length > MAX_SEARCH_RESULTS,
      };
    }

    if (showAllProjects || matching.length <= MAX_COLLAPSED_PROJECTS) {
      return {
        displayedProjects: matching,
        totalMatchingProjects: matching.length,
        hasMoreHidden: false,
      };
    }

    const top = matching.slice(0, MAX_COLLAPSED_PROJECTS);
    if (selectedProject && !top.some((p) => p.slug === selectedProject)) {
      const active = matching.find((p) => p.slug === selectedProject);
      if (active) {
        top.unshift(active);
      }
    }
    return {
      displayedProjects: top,
      totalMatchingProjects: matching.length,
      hasMoreHidden: true,
    };
  }, [projects, projectRisks, projectSearch, showAllProjects, selectedProject]);

  function handleApplyPr(e: React.FormEvent) {
    e.preventDefault();
    const parsed = Number.parseInt(prDraft.trim(), 10);
    if (Number.isInteger(parsed) && parsed > 0) {
      onChangeScope("pr", parsed);
      onNavigate({ kind: "workbench" });
    }
  }

  return (
    <aside
      data-testid="left-rail"
      style={{
        background: "var(--bg-rail)",
        borderRight: "1px solid var(--border-subtle)",
        display: "flex",
        flexDirection: "column",
        padding: "12px 11px 16px",
        overflowY: "auto",
        gap: 2,
      }}
    >
      {/* Brand + Theme Toggle */}
      <div
        style={{
          display: "flex",
          alignItems: "center",
          justifyContent: "space-between",
          padding: "2px 4px 12px",
          borderBottom: "1px solid var(--border-subtle)",
          marginBottom: 8,
        }}
      >
        <div style={{ display: "flex", alignItems: "center", gap: 8, minWidth: 0 }}>
          <ShieldCheck size={18} style={{ color: "var(--accent-border)", flexShrink: 0 }} />
          <div style={{ minWidth: 0 }}>
            <div
              style={{
                fontSize: 14,
                fontWeight: 700,
                letterSpacing: "-0.02em",
                color: "var(--text-strong)",
              }}
            >
              ephor Server
            </div>
            <div style={{ fontSize: 10.5, color: "var(--text-dim)" }}>Command Center</div>
          </div>
        </div>
        <button
          type="button"
          className="cc-btn"
          data-testid="theme-toggle"
          onClick={onToggleTheme}
          title={theme === "dark" ? "Passer en thème clair" : "Passer en thème sombre"}
          aria-label="Basculer le thème clair/sombre"
          style={{ padding: "5px 7px" }}
        >
          {theme === "dark" ? <Sun size={13} /> : <Moon size={13} />}
        </button>
      </div>

      {/* Organization selector */}
      <div style={{ marginBottom: 8 }}>
        <label
          htmlFor="org-selector"
          style={{
            display: "block",
            fontSize: 10,
            textTransform: "uppercase",
            letterSpacing: "0.08em",
            color: "var(--text-dim)",
            fontWeight: 700,
            margin: "0 4px 4px",
          }}
        >
          Organization
        </label>
        <select
          id="org-selector"
          data-testid="org-selector"
          className="cc-input"
          value={selectedOrg.slug}
          onChange={(e) => onSelectOrg(e.target.value)}
          style={{ width: "100%", fontWeight: 600 }}
        >
          {organizations.map((org) => (
            <option key={org.id} value={org.slug}>
              {org.name} ({org.slug})
            </option>
          ))}
        </select>
      </div>

      {/* Current User & Role + Logout */}
      <div
        className="cc-card"
        style={{
          padding: "8px 9px",
          marginBottom: 8,
          display: "flex",
          flexDirection: "column",
          gap: 6,
        }}
      >
        <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 6 }}>
          <div style={{ minWidth: 0 }}>
            <div
              style={{
                fontSize: 12,
                fontWeight: 600,
                color: "var(--text-strong)",
                overflow: "hidden",
                textOverflow: "ellipsis",
                whiteSpace: "nowrap",
              }}
            >
              {me.user.display_name}
            </div>
            <div
              style={{
                fontSize: 11,
                color: "var(--text-muted)",
                overflow: "hidden",
                textOverflow: "ellipsis",
                whiteSpace: "nowrap",
              }}
            >
              {me.user.email}
            </div>
          </div>
          <button
            type="button"
            className="cc-btn"
            data-testid="logout-button"
            onClick={onLogout}
            title="Se déconnecter"
            aria-label="Se déconnecter"
            style={{ padding: "5px 7px", flexShrink: 0 }}
          >
            <LogOut size={13} />
          </button>
        </div>
        <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between" }}>
          <span
            data-testid="user-role-badge"
            className="cc-badge"
            style={{
              background: "var(--pil-sast-bg)",
              color: "var(--pil-sast-fg)",
              borderColor: "var(--pil-sast-bd)",
            }}
          >
            {roleLabel(userRole)}
          </span>
          <span style={{ fontSize: 10.5, color: "var(--text-dim)" }}>
            Auth: {me.auth_method.toUpperCase()}
          </span>
        </div>
      </div>

      {/* Scope: Global TrackedBranch vs PR/MR Delta */}
      <SectionLabel>Périmètre</SectionLabel>
      <button
        type="button"
        data-testid="scope-global-btn"
        className={`cc-nav-btn ${
          activeView.kind === "workbench" && selectedProject === null && scopeMode === "global"
            ? "cc-nav-btn-active"
            : ""
        }`}
        onClick={() => {
          onSelectProject(null);
          onChangeScope("global", null);
          onNavigate({ kind: "workbench" });
        }}
      >
        <span style={{ display: "inline-flex", alignItems: "center", gap: 6 }}>
          <Globe size={13} />
          Tous les projets
        </span>
        <CountPill value={totalOpenAcrossProjects} />
      </button>

      <button
        type="button"
        data-testid="scope-pr-btn"
        className={`cc-nav-btn ${
          activeView.kind === "workbench" && scopeMode === "pr" ? "cc-nav-btn-active" : ""
        }`}
        onClick={() => {
          const nextPr = prNumber ?? (Number.parseInt(prDraft, 10) || 1);
          setPrDraft(String(nextPr));
          onChangeScope("pr", nextPr);
          onNavigate({ kind: "workbench" });
        }}
      >
        <span style={{ display: "inline-flex", alignItems: "center", gap: 6 }}>
          <GitPullRequest size={13} />
          Delta PR / MR {scopeMode === "pr" && prNumber ? `#${prNumber}` : ""}
        </span>
        {scopeMode === "pr" && qualityGate ? (
          <QualityGateBadge status={qualityGate.status} compact />
        ) : null}
      </button>

      {scopeMode === "pr" && (
        <form
          onSubmit={handleApplyPr}
          style={{ display: "flex", gap: 4, padding: "2px 4px 6px" }}
        >
          <input
            type="number"
            min={1}
            className="cc-input font-mono"
            data-testid="pr-number-input"
            placeholder="PR #"
            value={prDraft}
            onChange={(e) => setPrDraft(e.target.value)}
            style={{ width: "100%", padding: "4px 7px", fontSize: 12 }}
          />
          <button type="submit" className="cc-btn cc-btn-primary" style={{ padding: "4px 8px" }}>
            OK
          </button>
        </form>
      )}

      {/* Projects list: searchable, risk-sorted, bounded scroll container (scales to 1000+ projects) */}
      <div
        style={{
          display: "flex",
          alignItems: "center",
          justifyContent: "space-between",
          margin: "11px 6px 5px",
        }}
      >
        <span
          style={{
            fontSize: 10,
            textTransform: "uppercase",
            letterSpacing: "0.08em",
            color: "var(--text-dim)",
            fontWeight: 700,
          }}
        >
          Projets ({projects.length})
        </span>
        {projects.length > MAX_COLLAPSED_PROJECTS && !projectSearch.trim() && (
          <button
            type="button"
            data-testid="toggle-all-projects-btn"
            onClick={() => setShowAllProjects((v) => !v)}
            style={{
              background: "transparent",
              border: "none",
              color: "var(--accent-border)",
              fontSize: 10.5,
              fontWeight: 600,
              display: "inline-flex",
              alignItems: "center",
              gap: 2,
              padding: 0,
            }}
          >
            {showAllProjects ? (
              <>
                Top {MAX_COLLAPSED_PROJECTS} <ChevronUp size={11} />
              </>
            ) : (
              <>
                Tout ({projects.length}) <ChevronDown size={11} />
              </>
            )}
          </button>
        )}
      </div>

      {projects.length > 0 && (
        <div style={{ position: "relative", marginBottom: 6 }}>
          <Search
            size={12}
            style={{
              position: "absolute",
              left: 8,
              top: "50%",
              transform: "translateY(-50%)",
              color: "var(--text-dim)",
              pointerEvents: "none",
            }}
          />
          <input
            type="text"
            className="cc-input"
            data-testid="project-filter-input"
            placeholder="Filtrer les projets…"
            value={projectSearch}
            onChange={(e) => setProjectSearch(e.target.value)}
            style={{
              width: "100%",
              padding: "4px 24px 4px 26px",
              fontSize: 11.5,
            }}
          />
          {projectSearch && (
            <button
              type="button"
              aria-label="Effacer le filtre projets"
              onClick={() => setProjectSearch("")}
              style={{
                position: "absolute",
                right: 6,
                top: "50%",
                transform: "translateY(-50%)",
                background: "transparent",
                border: "none",
                color: "var(--text-dim)",
                padding: 2,
                display: "inline-flex",
              }}
            >
              <X size={11} />
            </button>
          )}
        </div>
      )}

      {projects.length === 0 ? (
        <div style={{ fontSize: 11.5, color: "var(--text-dim)", padding: "4px 8px" }}>
          Aucun projet configuré
        </div>
      ) : displayedProjects.length === 0 ? (
        <div style={{ fontSize: 11.5, color: "var(--text-dim)", padding: "4px 8px" }}>
          Aucun projet pour « {projectSearch} »
        </div>
      ) : (
        <div
          data-testid="project-list-scroll"
          style={{
            maxHeight: 224,
            overflowY: "auto",
            paddingRight: 2,
          }}
        >
          {displayedProjects.map((proj) => {
            const risk = projectRisks[proj.slug] ?? { openCount: 0, hasCritical: false };
            const dotColor =
              risk.hasCritical || risk.openCount >= 2
                ? "#ef4444"
                : risk.openCount === 1
                  ? "#f59e0b"
                  : "#22c55e";
            const isSelected = activeView.kind === "workbench" && selectedProject === proj.slug;
            return (
              <button
                key={proj.id}
                type="button"
                data-testid={`project-nav-${proj.slug}`}
                className={`cc-nav-btn ${isSelected ? "cc-nav-btn-active" : ""}`}
                onClick={() => {
                  onSelectProject(proj.slug);
                  onNavigate({ kind: "workbench" });
                }}
                title={proj.subpath ? `${proj.name} (${proj.subpath})` : proj.name}
              >
                <span
                  style={{
                    display: "inline-flex",
                    alignItems: "center",
                    gap: 7,
                    minWidth: 0,
                  }}
                >
                  <span
                    aria-hidden="true"
                    style={{
                      width: 8,
                      height: 8,
                      borderRadius: "50%",
                      background: dotColor,
                      flexShrink: 0,
                    }}
                  />
                  <span
                    style={{
                      overflow: "hidden",
                      textOverflow: "ellipsis",
                      whiteSpace: "nowrap",
                    }}
                  >
                    {proj.name}
                  </span>
                </span>
                <CountPill value={risk.openCount} />
              </button>
            );
          })}
          {hasMoreHidden && !projectSearch.trim() && (
            <button
              type="button"
              className="cc-nav-btn"
              onClick={() => setShowAllProjects(true)}
              style={{
                justifyContent: "center",
                fontSize: 11,
                color: "var(--accent-border)",
                marginTop: 2,
              }}
            >
              + {totalMatchingProjects - displayedProjects.length} autre(s) projet(s)…
            </button>
          )}
          {hasMoreHidden && projectSearch.trim() && (
            <div
              style={{
                fontSize: 10.5,
                color: "var(--text-dim)",
                padding: "4px 6px",
                textAlign: "center",
              }}
            >
              {MAX_SEARCH_RESULTS} affichés sur {totalMatchingProjects} — affinez la recherche
            </div>
          )}
        </div>
      )}

      {/* Quick Bucket Views */}
      <SectionLabel>Vues rapides</SectionLabel>
      {BUCKET_ITEMS.map((item) => {
        const count = bucketCounts[item.id];
        const isActive = activeView.kind === "workbench" && bucket === item.id;
        return (
          <button
            key={item.id}
            type="button"
            data-testid={`bucket-nav-${item.id}`}
            className={`cc-nav-btn ${isActive ? "cc-nav-btn-active" : ""}`}
            onClick={() => {
              onSelectBucket(item.id);
              onNavigate({ kind: "workbench" });
            }}
          >
            <span style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
              {item.label}
            </span>
            <CountPill value={count} testId={`bucket-count-${item.id}`} />
          </button>
        );
      })}

      {/* Admin Navigation (role-gated & categorized under Administration) */}
      {visibleAdminTabs.length > 0 && (
        <>
          <SectionLabel>Administration</SectionLabel>
          {ADMIN_CATEGORIES.map((category) => {
            const categoryTabs = visibleAdminTabs.filter((tab) => tab.category === category.id);
            if (categoryTabs.length === 0) return null;
            return (
              <div
                key={category.id}
                data-testid={`admin-group-${category.id}`}
                style={{
                  marginTop: 4,
                  marginBottom: 4,
                  paddingLeft: 6,
                  borderLeft: "1px solid var(--border-subtle)",
                }}
              >
                <div
                  style={{
                    fontSize: 10,
                    color: "var(--text-dim)",
                    fontWeight: 600,
                    padding: "2px 6px 3px",
                    letterSpacing: "0.03em",
                  }}
                >
                  {category.label}
                </div>
                {categoryTabs.map((tab) => {
                  const Icon = tab.icon;
                  const isActive = activeView.kind === "admin" && activeView.tabId === tab.id;
                  return (
                    <button
                      key={tab.id}
                      type="button"
                      data-testid={`admin-nav-${tab.id}`}
                      className={`cc-nav-btn ${isActive ? "cc-nav-btn-active" : ""}`}
                      onClick={() => onNavigate({ kind: "admin", tabId: tab.id })}
                    >
                      <span style={{ display: "inline-flex", alignItems: "center", gap: 7 }}>
                        <Icon size={13} />
                        {tab.shortLabel}
                      </span>
                    </button>
                  );
                })}
              </div>
            );
          })}
        </>
      )}
    </aside>
  );
}

function SectionLabel({ children }: { children: string }) {
  return (
    <div
      style={{
        fontSize: 10,
        textTransform: "uppercase",
        letterSpacing: "0.08em",
        color: "var(--text-dim)",
        margin: "11px 6px 5px",
        fontWeight: 700,
      }}
    >
      {children}
    </div>
  );
}

function CountPill({ value, testId }: { value: number; testId?: string }) {
  return (
    <span
      data-testid={testId}
      style={{
        fontSize: 11,
        color: "var(--text-muted)",
        background: "var(--bg-count)",
        padding: "1px 6px",
        borderRadius: 999,
        fontVariantNumeric: "tabular-nums",
        flexShrink: 0,
      }}
    >
      {value}
    </span>
  );
}
