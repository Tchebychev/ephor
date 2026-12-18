import { ArrowLeft } from "lucide-react";

import { ADMIN_CATEGORIES, ADMIN_TABS } from "../extensions/registry";
import type {
  AlertBucketCounts,
  AlertBucketFilter,
  AuthMeResponse,
  Organization,
  ProjectResponse,
} from "../types/domain";
import { highestRoleInOrg, roleSatisfies } from "../types/domain";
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
  bucket: AlertBucketFilter;
  onSelectBucket: (bucket: AlertBucketFilter) => void;
  bucketCounts: AlertBucketCounts;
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
  bucket,
  onSelectBucket,
  bucketCounts,
  tabId,
  onNavigate,
  theme,
  onToggleTheme,
  onLogout,
}: AdminPageProps) {
  const userRole = highestRoleInOrg(me, selectedOrg);
  const availableTabs = ADMIN_TABS.filter((tab) => roleSatisfies(userRole, tab.minRole));
  const activeTab = availableTabs.find((tab) => tab.id === tabId) ?? availableTabs[0] ?? null;
  const ActiveTabComponent = activeTab?.component ?? null;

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
        bucket={bucket}
        onSelectBucket={onSelectBucket}
        bucketCounts={bucketCounts}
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
              <h1 style={{ margin: 0, fontSize: 15, fontWeight: 700, color: "var(--text-strong)" }}>
                Administration — {selectedOrg.name}
              </h1>
              <div style={{ fontSize: 11.5, color: "var(--text-muted)" }}>
                Gouvernance RBAC, Projets, Jetons API & AuditLog
              </div>
            </div>
          </div>

          <nav style={{ display: "flex", gap: 10, flexWrap: "wrap", alignItems: "center" }}>
            {ADMIN_CATEGORIES.map((category, idx) => {
              const categoryTabs = availableTabs.filter((tab) => tab.category === category.id);
              if (categoryTabs.length === 0) return null;
              return (
                <div
                  key={category.id}
                  style={{
                    display: "inline-flex",
                    alignItems: "center",
                    gap: 5,
                    paddingLeft: idx > 0 ? 10 : 0,
                    borderLeft: idx > 0 ? "1px solid var(--border-subtle)" : "none",
                  }}
                >
                  {categoryTabs.map((tab) => {
                    const Icon = tab.icon;
                    const isSelected = activeTab?.id === tab.id;
                    return (
                      <button
                        key={tab.id}
                        type="button"
                        data-testid={`admin-tab-${tab.id}`}
                        className={`cc-chip ${isSelected ? "cc-chip-active" : ""}`}
                        onClick={() => onNavigate({ kind: "admin", tabId: tab.id })}
                        style={{ display: "inline-flex", alignItems: "center", gap: 6 }}
                      >
                        <Icon size={13} />
                        {tab.label}
                      </button>
                    );
                  })}
                </div>
              );
            })}
          </nav>
        </header>

        <div style={{ flex: 1, overflowY: "auto", padding: "18px 22px 32px" }}>
          {ActiveTabComponent ? (
            <ActiveTabComponent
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
