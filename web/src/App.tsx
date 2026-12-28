import { useCallback, useEffect, useMemo, useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";

import { api, ApiClientError, setCsrfToken } from "./api/client";
import type { AlertBucketFilter, AuthMeResponse } from "./types/domain";
import type { AppView, ProjectRiskSummary } from "./components/LeftRail";
import { AdminPage } from "./pages/AdminPage";
import { LoginPage } from "./pages/LoginPage";
import { OrganizationScanJobsPage } from "./pages/OrganizationScanJobsPage";
import { ProjectsOverviewPage } from "./pages/ProjectsOverviewPage";
import { WorkbenchPage } from "./pages/WorkbenchPage";
import type { ProjectView } from "./pages/WorkbenchPage";

function parseInitialView(): AppView {
  const path = window.location.pathname;
  if (path === "/scan-jobs") {
    return { kind: "organization-scan-jobs" };
  }
  if (path === "/projects") {
    return { kind: "projects" };
  }
  if (path.startsWith("/admin/")) {
    const tabId = path.slice("/admin/".length).split("/")[0] || "organizations";
    return { kind: "admin", tabId };
  }
  if (path === "/admin") {
    return { kind: "admin", tabId: "organizations" };
  }
  return { kind: "workbench" };
}

interface DeepLinkState {
  org: string | null;
  project: string | null;
  scopeMode: "global" | "pr";
  prNumber: number | null;
  gitRef: string | null;
  projectView: ProjectView;
  alertId: string | null;
}

function parseProjectView(value: string | null): ProjectView {
  switch (value) {
    case "dependencies":
    case "server-scans":
    case "git-references":
      return value;
    default:
      return "alerts";
  }
}

function parseDeepLinkFromSearch(search: string): DeepLinkState {
  const params = new URLSearchParams(search);
  const org = params.get("org")?.trim() || null;
  const project = params.get("project")?.trim() || null;
  const rawPr = params.get("pr")?.trim() ?? "";
  const parsedPr = /^\d+$/.test(rawPr) ? Number.parseInt(rawPr, 10) : null;
  const prNumber = parsedPr !== null && parsedPr > 0 ? parsedPr : null;
  const scopeMode: "global" | "pr" = prNumber !== null ? "pr" : "global";
  const alertId = params.get("alert")?.trim() || null;
  const gitRef = project && scopeMode === "global" ? params.get("ref")?.trim() || null : null;
  const projectView =
    project && scopeMode === "global" ? parseProjectView(params.get("section")) : "alerts";
  return { org, project, scopeMode, prNumber, gitRef, projectView, alertId };
}

function buildWorkbenchSearch(state: DeepLinkState): string {
  const params = new URLSearchParams();
  if (state.org) params.set("org", state.org);
  if (state.project) params.set("project", state.project);
  if (state.scopeMode === "pr" && state.prNumber && state.prNumber > 0) {
    params.set("pr", String(state.prNumber));
  }
  if (state.scopeMode === "global" && state.project && state.gitRef) {
    params.set("ref", state.gitRef);
  }
  if (state.scopeMode === "global" && state.project && state.projectView !== "alerts") {
    params.set("section", state.projectView);
  }
  if (state.alertId) params.set("alert", state.alertId);
  const qs = params.toString();
  return qs ? `?${qs}` : "";
}

function syncPathForView(view: AppView, search = "") {
  const target =
    view.kind === "admin"
      ? `/admin/${view.tabId}`
      : view.kind === "projects"
        ? "/projects"
        : view.kind === "organization-scan-jobs"
          ? `/scan-jobs${search}`
          : `/${search}`;
  const current = `${window.location.pathname}${window.location.search}`;
  if (current !== target) {
    window.history.pushState(null, "", target);
  }
}

export function App() {
  const queryClient = useQueryClient();
  const [initialDeepLink] = useState<DeepLinkState>(() =>
    parseDeepLinkFromSearch(window.location.search),
  );
  const [theme, setTheme] = useState<"dark" | "light">("dark");
  const [activeView, setActiveView] = useState<AppView>(parseInitialView);
  const [selectedOrgSlug, setSelectedOrgSlug] = useState<string | null>(initialDeepLink.org);
  const [selectedProject, setSelectedProject] = useState<string | null>(initialDeepLink.project);
  const [scopeMode, setScopeMode] = useState<"global" | "pr">(initialDeepLink.scopeMode);
  const [prNumber, setPrNumber] = useState<number | null>(initialDeepLink.prNumber);
  const [gitRef, setGitRef] = useState<string | null>(initialDeepLink.gitRef);
  const [projectView, setProjectView] = useState<ProjectView>(initialDeepLink.projectView);
  const [selectedAlertId, setSelectedAlertId] = useState<string | null>(initialDeepLink.alertId);
  const [deepLinkAlertId, setDeepLinkAlertId] = useState<string | null>(initialDeepLink.alertId);
  const [bucket, setBucket] = useState<AlertBucketFilter>("open");

  const handleSelectAlert = useCallback((alertId: string | null) => {
    setSelectedAlertId(alertId);
    setDeepLinkAlertId(null);
  }, []);

  useEffect(() => {
    document.documentElement.setAttribute("data-theme", theme);
  }, [theme]);

  useEffect(() => {
    const onPopState = () => {
      setActiveView(parseInitialView());
      const parsed = parseDeepLinkFromSearch(window.location.search);
      setSelectedOrgSlug(parsed.org);
      setSelectedProject(parsed.project);
      setScopeMode(parsed.scopeMode);
      setPrNumber(parsed.prNumber);
      setGitRef(parsed.gitRef);
      setProjectView(parsed.projectView);
      setSelectedAlertId(parsed.alertId);
      setDeepLinkAlertId(parsed.alertId);
    };
    window.addEventListener("popstate", onPopState);
    return () => window.removeEventListener("popstate", onPopState);
  }, []);

  const meQuery = useQuery({
    queryKey: ["auth-me"],
    queryFn: () => api.getMe(),
    retry: false,
  });

  const me: AuthMeResponse | null = meQuery.isError ? null : (meQuery.data ?? null);

  const orgsQuery = useQuery({
    queryKey: ["organizations"],
    queryFn: () => api.listOrganizations(),
    enabled: Boolean(me),
  });

  const organizations = orgsQuery.data ?? [];
  const selectedOrg =
    organizations.find((o) => o.slug === selectedOrgSlug) ?? organizations[0] ?? null;

  useEffect(() => {
    if (!me || !selectedOrg || activeView.kind !== "workbench") {
      return;
    }
    const nextSearch = buildWorkbenchSearch({
      org: selectedOrg.slug,
      project: selectedProject,
      scopeMode,
      prNumber,
      gitRef,
      projectView,
      alertId: selectedAlertId,
    });
    const nextUrl = `/${nextSearch}`;
    const currentUrl = `${window.location.pathname}${window.location.search}`;
    if (currentUrl !== nextUrl) {
      window.history.replaceState(null, "", nextUrl);
    }
  }, [
    me,
    selectedOrg,
    activeView.kind,
    selectedProject,
    scopeMode,
    prNumber,
    gitRef,
    projectView,
    selectedAlertId,
  ]);

  const projectsQuery = useQuery({
    queryKey: ["projects", selectedOrg?.slug],
    queryFn: () => api.listProjects(selectedOrg!.slug),
    enabled: Boolean(me && selectedOrg),
  });

  const projects = projectsQuery.data ?? [];

  // Exact PostgreSQL-aggregated open & critical counts returned directly by GET /projects.
  const projectRisks = useMemo<Record<string, ProjectRiskSummary>>(() => {
    const map: Record<string, ProjectRiskSummary> = {};
    for (const proj of projects) {
      map[proj.slug] = {
        openCount: proj.open_alerts_count ?? 0,
        hasCritical: (proj.critical_alerts_count ?? 0) > 0,
      };
    }
    return map;
  }, [projects]);

  function handleNavigate(view: AppView) {
    setActiveView(view);
    if (view.kind === "workbench" && selectedOrg) {
      syncPathForView(
        view,
        buildWorkbenchSearch({
          org: selectedOrg.slug,
          project: selectedProject,
          scopeMode,
          prNumber,
          gitRef,
          projectView,
          alertId: selectedAlertId,
        }),
      );
    } else {
      setProjectView("alerts");
      const search =
        view.kind === "organization-scan-jobs" && selectedOrg
          ? `?org=${encodeURIComponent(selectedOrg.slug)}`
          : "";
      syncPathForView(view, search);
    }
  }

  function handleSelectOrg(slug: string) {
    setSelectedOrgSlug(slug);
    setSelectedProject(null);
    setScopeMode("global");
    setPrNumber(null);
    setGitRef(null);
    setSelectedAlertId(null);
    setDeepLinkAlertId(null);
    if (activeView.kind === "organization-scan-jobs") {
      syncPathForView(activeView, `?org=${encodeURIComponent(slug)}`);
    }
  }

  function handleSelectProject(slug: string | null) {
    setSelectedProject(slug);
    setGitRef(null);
    setSelectedAlertId(null);
    setDeepLinkAlertId(null);
  }

  function handleChangeScope(mode: "global" | "pr", pr: number | null) {
    setScopeMode(mode);
    setPrNumber(pr);
    setGitRef(null);
    setSelectedAlertId(null);
    setDeepLinkAlertId(null);
  }

  function handleSelectGitRef(reference: string) {
    if (!selectedOrg || !selectedProject) return;
    setGitRef(reference);
    handleSelectAlert(null);
    syncPathForView(
      { kind: "workbench" },
      buildWorkbenchSearch({
        org: selectedOrg.slug,
        project: selectedProject,
        scopeMode: "global",
        prNumber: null,
        gitRef: reference,
        projectView,
        alertId: null,
      }),
    );
  }

  function handleSelectProjectView(view: ProjectView) {
    setProjectView(view);
    if (!selectedOrg || !selectedProject || scopeMode !== "global") return;
    syncPathForView(
      { kind: "workbench" },
      buildWorkbenchSearch({
        org: selectedOrg.slug,
        project: selectedProject,
        scopeMode,
        prNumber,
        gitRef,
        projectView: view,
        alertId: selectedAlertId,
      }),
    );
  }

  function handleOpenProject(slug: string) {
    setSelectedProject(slug);
    setScopeMode("global");
    setPrNumber(null);
    setGitRef(null);
    setProjectView("alerts");
    setSelectedAlertId(null);
    setDeepLinkAlertId(null);
    const nextView: AppView = { kind: "workbench" };
    setActiveView(nextView);
    if (selectedOrg) {
      syncPathForView(
        nextView,
        buildWorkbenchSearch({
          org: selectedOrg.slug,
          project: slug,
          scopeMode: "global",
          prNumber: null,
          gitRef: null,
          projectView: "alerts",
          alertId: null,
        }),
      );
    }
  }

  function handleAuthenticated(authenticatedMe: AuthMeResponse) {
    queryClient.setQueryData(["auth-me"], authenticatedMe);
    void queryClient.invalidateQueries({ queryKey: ["organizations"] });
    if (window.location.pathname === "/login") {
      syncPathForView({ kind: "workbench" }, window.location.search);
      setActiveView({ kind: "workbench" });
    }
  }

  async function handleLogout() {
    try {
      await api.logout();
    } catch (err) {
      if (!(err instanceof ApiClientError && err.status === 401)) {
        // Always clear client session state even if cookie was already revoked.
      }
    } finally {
      setCsrfToken(null);
      setSelectedOrgSlug(null);
      setSelectedProject(null);
      setScopeMode("global");
      setPrNumber(null);
      setGitRef(null);
      setProjectView("alerts");
      setSelectedAlertId(null);
      setDeepLinkAlertId(null);
      setBucket("open");
      setActiveView({ kind: "workbench" });
      syncPathForView({ kind: "workbench" });
      queryClient.setQueryData(["auth-me"], null);
      queryClient.removeQueries({
        predicate: (query) => query.queryKey[0] !== "auth-me",
      });
    }
  }

  if (meQuery.isLoading) {
    return (
      <div
        style={{
          minHeight: "100vh",
          display: "flex",
          alignItems: "center",
          justifyContent: "center",
          color: "var(--text-muted)",
          fontSize: 13,
        }}
      >
        Initialisation d&apos;ephor Server…
      </div>
    );
  }

  if (!me) {
    return (
      <LoginPage
        onAuthenticated={handleAuthenticated}
        theme={theme}
        onToggleTheme={() => setTheme((t) => (t === "dark" ? "light" : "dark"))}
      />
    );
  }

  if (orgsQuery.isLoading || !selectedOrg) {
    return (
      <div
        style={{
          minHeight: "100vh",
          display: "flex",
          alignItems: "center",
          justifyContent: "center",
          color: "var(--text-muted)",
          fontSize: 13,
        }}
      >
        {orgsQuery.isLoading
          ? "Chargement des Organizations…"
          : "Aucune Organization accessible pour ce compte."}
      </div>
    );
  }

  if (activeView.kind === "projects") {
    return (
      <ProjectsOverviewPage
        me={me}
        organizations={organizations}
        selectedOrg={selectedOrg}
        onSelectOrg={handleSelectOrg}
        projects={projects}
        projectRisks={projectRisks}
        scopeMode={scopeMode}
        prNumber={prNumber}
        onChangeScope={handleChangeScope}
        onOpenProject={handleOpenProject}
        onNavigate={handleNavigate}
        theme={theme}
        onToggleTheme={() => setTheme((t) => (t === "dark" ? "light" : "dark"))}
        onLogout={() => void handleLogout()}
      />
    );
  }

  if (activeView.kind === "organization-scan-jobs") {
    return (
      <OrganizationScanJobsPage
        me={me}
        organizations={organizations}
        selectedOrg={selectedOrg}
        onSelectOrg={handleSelectOrg}
        projects={projects}
        projectRisks={projectRisks}
        selectedProject={selectedProject}
        onSelectProject={handleSelectProject}
        scopeMode={scopeMode}
        prNumber={prNumber}
        onChangeScope={handleChangeScope}
        qualityGate={null}
        activeView={activeView}
        onNavigate={handleNavigate}
        theme={theme}
        onToggleTheme={() => setTheme((t) => (t === "dark" ? "light" : "dark"))}
        onLogout={() => void handleLogout()}
        onOpenProject={handleOpenProject}
      />
    );
  }

  if (activeView.kind === "admin") {
    return (
      <AdminPage
        me={me}
        organizations={organizations}
        selectedOrg={selectedOrg}
        onSelectOrg={handleSelectOrg}
        projects={projects}
        projectRisks={projectRisks}
        selectedProject={selectedProject}
        onSelectProject={handleSelectProject}
        scopeMode={scopeMode}
        prNumber={prNumber}
        onChangeScope={handleChangeScope}
        tabId={activeView.tabId}
        onNavigate={handleNavigate}
        theme={theme}
        onToggleTheme={() => setTheme((t) => (t === "dark" ? "light" : "dark"))}
        onLogout={() => void handleLogout()}
      />
    );
  }

  return (
    <WorkbenchPage
      me={me}
      organizations={organizations}
      selectedOrg={selectedOrg}
      onSelectOrg={handleSelectOrg}
      projects={projects}
      projectRisks={projectRisks}
      selectedProject={selectedProject}
      onSelectProject={handleSelectProject}
      scopeMode={scopeMode}
      prNumber={prNumber}
      onChangeScope={handleChangeScope}
      gitRef={gitRef}
      onSelectGitRef={handleSelectGitRef}
      onResolveGitRef={setGitRef}
      bucket={bucket}
      onSelectBucket={setBucket}
      selectedAlertId={selectedAlertId}
      onSelectAlert={handleSelectAlert}
      deepLinkAlertId={deepLinkAlertId}
      projectView={projectView}
      onSelectProjectView={handleSelectProjectView}
      activeView={activeView}
      onNavigate={handleNavigate}
      theme={theme}
      onToggleTheme={() => setTheme((t) => (t === "dark" ? "light" : "dark"))}
      onLogout={() => void handleLogout()}
    />
  );
}
