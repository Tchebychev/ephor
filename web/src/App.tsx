import { useEffect, useMemo, useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";

import { api, ApiClientError, setCsrfToken } from "./api/client";
import type { AlertBucketCounts, AlertBucketFilter, AuthMeResponse } from "./types/domain";
import type { AppView, ProjectRiskSummary } from "./components/LeftRail";
import { AdminPage } from "./pages/AdminPage";
import { LoginPage } from "./pages/LoginPage";
import { WorkbenchPage } from "./pages/WorkbenchPage";

function parseInitialView(): AppView {
  const path = window.location.pathname;
  if (path.startsWith("/admin/")) {
    const tabId = path.slice("/admin/".length).split("/")[0] || "organizations";
    return { kind: "admin", tabId };
  }
  if (path === "/admin") {
    return { kind: "admin", tabId: "organizations" };
  }
  return { kind: "workbench" };
}

function syncPathForView(view: AppView) {
  const target = view.kind === "admin" ? `/admin/${view.tabId}` : "/";
  if (window.location.pathname !== target) {
    window.history.pushState(null, "", target);
  }
}

const EMPTY_COUNTS: AlertBucketCounts = {
  open: 0,
  suppressed: 0,
  triaged: 0,
  fixed: 0,
  all: 0,
};

export function App() {
  const queryClient = useQueryClient();
  const [theme, setTheme] = useState<"dark" | "light">("dark");
  const [activeView, setActiveView] = useState<AppView>(parseInitialView);
  const [selectedOrgSlug, setSelectedOrgSlug] = useState<string | null>(null);
  const [selectedProject, setSelectedProject] = useState<string | null>(null);
  const [scopeMode, setScopeMode] = useState<"global" | "pr">("global");
  const [prNumber, setPrNumber] = useState<number | null>(null);
  const [bucket, setBucket] = useState<AlertBucketFilter>("open");

  useEffect(() => {
    document.documentElement.setAttribute("data-theme", theme);
  }, [theme]);

  useEffect(() => {
    const onPopState = () => setActiveView(parseInitialView());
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

  const projectsQuery = useQuery({
    queryKey: ["projects", selectedOrg?.slug],
    queryFn: () => api.listProjects(selectedOrg!.slug),
    enabled: Boolean(me && selectedOrg),
  });

  const projects = projectsQuery.data ?? [];

  // Org-wide open alerts summary powers left-rail risk dots & open counts across projects.
  const projectRisksQuery = useQuery({
    queryKey: ["project-risks", selectedOrg?.slug],
    queryFn: () =>
      api.listOrgAlerts(selectedOrg!.slug, {
        bucket: "open",
        limit: 200,
        offset: 0,
      }),
    enabled: Boolean(me && selectedOrg),
  });

  const projectRisks = useMemo<Record<string, ProjectRiskSummary>>(() => {
    const map: Record<string, ProjectRiskSummary> = {};
    for (const proj of projects) {
      map[proj.slug] = { openCount: 0, hasCritical: false };
    }
    for (const alert of projectRisksQuery.data?.items ?? []) {
      const prev = map[alert.project_slug] ?? { openCount: 0, hasCritical: false };
      prev.openCount += 1;
      if (alert.severity === "critical") prev.hasCritical = true;
      map[alert.project_slug] = prev;
    }
    return map;
  }, [projects, projectRisksQuery.data]);

  function handleNavigate(view: AppView) {
    setActiveView(view);
    syncPathForView(view);
  }

  function handleSelectOrg(slug: string) {
    setSelectedOrgSlug(slug);
    setSelectedProject(null);
    setScopeMode("global");
    setPrNumber(null);
  }

  function handleAuthenticated(authenticatedMe: AuthMeResponse) {
    queryClient.setQueryData(["auth-me"], authenticatedMe);
    void queryClient.invalidateQueries({ queryKey: ["organizations"] });
    if (window.location.pathname === "/login") {
      syncPathForView({ kind: "workbench" });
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
        onSelectProject={setSelectedProject}
        scopeMode={scopeMode}
        prNumber={prNumber}
        onChangeScope={(mode, pr) => {
          setScopeMode(mode);
          setPrNumber(pr);
        }}
        bucket={bucket}
        onSelectBucket={setBucket}
        bucketCounts={projectRisksQuery.data?.bucket_counts ?? EMPTY_COUNTS}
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
      onSelectProject={setSelectedProject}
      scopeMode={scopeMode}
      prNumber={prNumber}
      onChangeScope={(mode, pr) => {
        setScopeMode(mode);
        setPrNumber(pr);
      }}
      bucket={bucket}
      onSelectBucket={setBucket}
      activeView={activeView}
      onNavigate={handleNavigate}
      theme={theme}
      onToggleTheme={() => setTheme((t) => (t === "dark" ? "light" : "dark"))}
      onLogout={() => void handleLogout()}
    />
  );
}
