import { useState } from "react";
import {
  Activity,
  FolderKanban,
  GitPullRequest,
  LogOut,
  Moon,
  ShieldAlert,
  ShieldCheck,
  Sun,
} from "lucide-react";

import { ADMIN_CATEGORIES, ADMIN_TABS } from "../extensions/registry";
import type {
  AuthMeResponse,
  Organization,
  ProjectResponse,
  QualityGateOverview,
} from "../types/domain";
import { highestRoleInOrg, roleLabel, roleSatisfies } from "../types/domain";
import { QualityGateBadge } from "./Badges";

export type AppView =
  | { kind: "workbench" }
  | { kind: "projects" }
  | { kind: "organization-scan-jobs" }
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
  qualityGate: QualityGateOverview | null | undefined;
  activeView: AppView;
  onNavigate: (view: AppView) => void;
  theme: "dark" | "light";
  onToggleTheme: () => void;
  onLogout: () => void;
}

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
  qualityGate,
  activeView,
  onNavigate,
  theme,
  onToggleTheme,
  onLogout,
}: LeftRailProps) {
  const [prDraft, setPrDraft] = useState<string>(prNumber ? String(prNumber) : "");
  const userRole = highestRoleInOrg(me, selectedOrg);

  const visibleAdminTabs = ADMIN_TABS.filter((tab) => roleSatisfies(userRole, tab.minRole));

  const totalOpenAcrossProjects = Object.values(projectRisks).reduce(
    (sum, item) => sum + item.openCount,
    0,
  );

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

      {/* Scope: Toutes les alertes vs Annuaire Projets vs Delta PR/MR */}
      <SectionLabel>Périmètre</SectionLabel>
      <button
        type="button"
        data-testid="scope-projects-btn"
        className={`cc-nav-btn ${
          activeView.kind === "projects" ||
          (activeView.kind === "workbench" && selectedProject !== null && scopeMode === "global")
            ? "cc-nav-btn-active"
            : ""
        }`}
        onClick={() => {
          onChangeScope("global", null);
          onNavigate({ kind: "projects" });
        }}
      >
        <span style={{ display: "inline-flex", alignItems: "center", gap: 6 }}>
          <FolderKanban size={13} />
          Projets
        </span>
        <CountPill value={projects.length} />
      </button>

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
          <ShieldAlert size={13} />
          Toutes les alertes
        </span>
        <CountPill value={totalOpenAcrossProjects} />
      </button>

      {roleSatisfies(userRole, "security_lead") && (
        <button
          type="button"
          data-testid="scope-org-scan-jobs-btn"
          className={`cc-nav-btn ${
            activeView.kind === "organization-scan-jobs" ? "cc-nav-btn-active" : ""
          }`}
          onClick={() => onNavigate({ kind: "organization-scan-jobs" })}
        >
          <span style={{ display: "inline-flex", alignItems: "center", gap: 6 }}>
            <Activity size={13} />
            Analyses en cours
          </span>
        </button>
      )}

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
