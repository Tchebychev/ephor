import { useInfiniteQuery } from "@tanstack/react-query";
import { Activity, ArrowUpRight, Clock3, Loader2, RefreshCw } from "lucide-react";

import { api } from "../api/client";
import { LeftRail } from "../components/LeftRail";
import type { LeftRailProps } from "../components/LeftRail";
import { formatTimestamp, gitReferenceLabel } from "../types/domain";

export interface OrganizationScanJobsPageProps extends LeftRailProps {
  onOpenProject: (projectSlug: string) => void;
}

export function OrganizationScanJobsPage({
  onOpenProject,
  ...railProps
}: OrganizationScanJobsPageProps) {
  const { selectedOrg } = railProps;
  const jobsQuery = useInfiniteQuery({
    queryKey: ["organization-active-scan-jobs", selectedOrg.slug],
    initialPageParam: 0,
    queryFn: ({ pageParam }) =>
      api.listOrganizationActiveScanJobs(selectedOrg.slug, {
        limit: 100,
        offset: pageParam,
      }),
    getNextPageParam: (lastPage) =>
      lastPage.has_more ? lastPage.offset + lastPage.limit : undefined,
    refetchInterval: 10_000,
  });
  const jobs = jobsQuery.data?.pages.flatMap((page) => page.items) ?? [];

  return (
    <div className="cc-admin-shell" data-testid="organization-scan-jobs-page">
      <LeftRail {...railProps} />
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
              <Activity size={15} aria-hidden="true" />
              Analyses en cours
            </h1>
            <div style={{ fontSize: 11.5, color: "var(--text-muted)" }}>
              Analyses serveur · {selectedOrg.name}
            </div>
          </div>
          <button
            type="button"
            className="cc-btn"
            data-testid="refresh-organization-scan-jobs"
            onClick={() => void jobsQuery.refetch()}
            disabled={jobsQuery.isFetching}
          >
            <RefreshCw size={12} className={jobsQuery.isFetching ? "cc-spin" : undefined} />
            Actualiser
          </button>
        </header>

        <section
          style={{
            padding: 18,
            overflow: "auto",
            display: "flex",
            flexDirection: "column",
            gap: 12,
          }}
          aria-live="polite"
        >
          {jobsQuery.isPending ? (
            <div role="status" className="cc-card">
              <Loader2 size={14} className="cc-spin" aria-hidden="true" /> Chargement des analyses…
            </div>
          ) : jobsQuery.isError ? (
            <div role="alert" className="cc-card">
              Impossible de charger les analyses de cette organisation.
            </div>
          ) : jobs.length === 0 ? (
            <div role="status" className="cc-card" style={{ fontSize: 12 }}>
              Aucune analyse serveur en attente ou en cours.
            </div>
          ) : (
            <ul
              data-testid="organization-scan-jobs-list"
              style={{
                listStyle: "none",
                padding: 0,
                margin: 0,
                display: "flex",
                flexDirection: "column",
                gap: 8,
              }}
            >
              {jobs.map(({ job, project_name, project_slug }) => (
                <li
                  key={job.id}
                  className="cc-card"
                  data-testid={`org-scan-job-${project_slug}`}
                  style={{
                    display: "flex",
                    justifyContent: "space-between",
                    alignItems: "flex-start",
                    flexWrap: "wrap",
                    gap: 12,
                  }}
                >
                  <div style={{ minWidth: 0 }}>
                    <button
                      type="button"
                      className="cc-btn"
                      data-testid={`open-org-scan-job-project-${project_slug}`}
                      onClick={() => onOpenProject(project_slug)}
                    >
                      {project_name} <ArrowUpRight size={12} aria-hidden="true" />
                    </button>
                    <div className="font-mono" style={{ fontSize: 11, color: "var(--text-muted)" }}>
                      {project_slug} · {gitReferenceLabel(job.git_ref)}
                    </div>
                    <div style={{ display: "flex", flexWrap: "wrap", gap: 5, marginTop: 6 }}>
                      {job.requested_pillars.map((pillar) => (
                        <span className="cc-chip" key={pillar}>
                          {pillar.toUpperCase()}
                        </span>
                      ))}
                    </div>
                  </div>
                  <div style={{ display: "flex", flexDirection: "column", alignItems: "flex-end", gap: 5 }}>
                    <span
                      className={
                        job.status === "running"
                          ? "cc-conn-badge cc-conn-badge-testing"
                          : "cc-conn-badge cc-conn-badge-untested"
                      }
                    >
                      {job.status === "running" ? (
                        <Loader2 size={11} className="cc-spin" aria-hidden="true" />
                      ) : (
                        <Clock3 size={11} aria-hidden="true" />
                      )}
                      {job.status === "running" ? "En cours" : "En attente"}
                    </span>
                    <span style={{ fontSize: 11, color: "var(--text-muted)" }}>
                      {formatTimestamp(job.created_at)}
                    </span>
                  </div>
                </li>
              ))}
            </ul>
          )}

          {jobsQuery.hasNextPage && (
            <button
              type="button"
              className="cc-btn"
              data-testid="load-more-organization-scan-jobs"
              disabled={jobsQuery.isFetchingNextPage}
              onClick={() => void jobsQuery.fetchNextPage()}
            >
              {jobsQuery.isFetchingNextPage ? "Chargement…" : "Afficher plus"}
            </button>
          )}
        </section>
      </main>
    </div>
  );
}
