import { useState } from "react";
import { ArrowLeft } from "lucide-react";

import { ADMIN_CATEGORIES, ADMIN_TABS } from "../extensions/registry";
import type {
  AuthMeResponse,
  Organization,
  ProjectResponse,
} from "../types/domain";
import { highestRoleInOrg, roleSatisfies } from "../types/domain";
import { HeaderSearch } from "../components/HeaderSearch";
import type { AppView, ProjectRiskSummary } from "../components/LeftRail";
import { LeftRail } from "../components/LeftRail";

export interface AdminPageProps {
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
  tabId: string;
  onNavigate: (view: AppView) => void;
  theme: "dark" | "light";
  onToggleTheme: () => void;
  onLogout: () => void;
}

export function AdminPage({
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
  tabId,
  onNavigate,
  theme,
  onToggleTheme,
  onLogout,
}: AdminPageProps) {
  const [headerQuery, setHeaderQuery] = useState("");
  const userRole = highestRoleInOrg(me, selectedOrg);
  const availableTabs = ADMIN_TABS.filter((tab) => roleSatisfies(userRole, tab.minRole));
  const activeTab = availableTabs.find((tab) => tab.id === tabId) ?? availableTabs[0] ?? null;
  const activeCategory = activeTab
    ? ADMIN_CATEGORIES.find((cat) => cat.id === activeTab.category) ?? null
    : null;
  const ActiveTabComponent = activeTab?.component ?? null;
  const ActiveIcon = activeTab?.icon ?? null;
  const isOrgScopedConfiguration =
    activeTab?.category === "scm" ||
    activeTab?.category === "identity" ||
    activeTab?.id === "security-gates" ||
    activeTab?.id === "registries" ||
    activeTab?.id === "scan-schedules" ||
    activeTab?.id === "scan-jobs" ||
    activeTab?.id === "webhooks";

  return (
    <div className="cc-admin-shell" data-testid="admin-page">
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
        qualityGate={null}
        activeView={{ kind: "admin", tabId: activeTab?.id ?? tabId }}
        onNavigate={onNavigate}
        theme={theme}
        onToggleTheme={onToggleTheme}
        onLogout={onLogout}
      />

      <main style={{ display: "flex", flexDirection: "column", minWidth: 0, overflow: "hidden" }}>
        <header
          style={{
            padding: "12px 20px",
            borderBottom: "1px solid var(--border-subtle)",
            background: "var(--bg-topbar)",
            display: "flex",
            alignItems: "center",
            justifyContent: "space-between",
            flexWrap: "wrap",
            gap: 12,
          }}
        >
          <div style={{ display: "flex", alignItems: "center", gap: 12 }}>
            <button
              type="button"
              className="cc-btn"
              data-testid="back-to-workbench-btn"
              onClick={() => onNavigate({ kind: "workbench" })}
            >
              <ArrowLeft size={13} /> Workbench
            </button>
            <div>
              <h1
                style={{
                  margin: 0,
                  fontSize: 15,
                  fontWeight: 700,
                  color: "var(--text-strong)",
                  display: "inline-flex",
                  alignItems: "center",
                  gap: 7,
                }}
              >
                {ActiveIcon ? <ActiveIcon size={15} /> : null}
                {activeTab ? activeTab.label : "Administration"}
              </h1>
              <div style={{ fontSize: 11.5, color: "var(--text-muted)" }}>
                Administration · {selectedOrg.name}
                {activeCategory ? ` · ${activeCategory.label}` : ""}
              </div>
            </div>
          </div>

          <HeaderSearch
            value={headerQuery}
            onChange={setHeaderQuery}
            projects={projects}
            projectRisks={projectRisks}
            onJumpToProject={(slug) => {
              onSelectProject(slug);
              onChangeScope("global", null);
              onNavigate({ kind: "workbench" });
            }}
            onOpenProjectsDirectory={() => onNavigate({ kind: "projects" })}
            placeholder="Aller rapidement à un projet…"
            testId="admin-header-search-input"
          />
        </header>

        <div className="cc-admin-content">
          {ActiveTabComponent ? (
            <ActiveTabComponent
              key={isOrgScopedConfiguration ? selectedOrg.id : undefined}
              me={me}
              organization={selectedOrg}
              onSelectOrganization={onSelectOrg}
            />
          ) : (
            <div className="cc-card" style={{ color: "var(--text-muted)", fontSize: 13 }}>
              Permissions insuffisantes pour accéder aux vues d&apos;administration de cette
              Organization.
            </div>
          )}
        </div>
      </main>
    </div>
  );
}
