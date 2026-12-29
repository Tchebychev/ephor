import { useInfiniteQuery } from "@tanstack/react-query";
import { Activity, ArrowUpRight, Clock3, Loader2, RefreshCw } from "lucide-react";

import { api } from "../../api/client";
import type { AdminTabProps } from "../../extensions/registry";
import type { OrganizationActiveScanJobsResponse } from "../../types/domain";
import { formatTimestamp, gitReferenceLabel } from "../../types/domain";
import { ephorProjectHref } from "./scmRepositoryLinks";

type ActiveScanJob = OrganizationActiveScanJobsResponse["items"][number];

export function ScannerOperationsTab({ organization }: AdminTabProps) {
  const jobsQuery = useInfiniteQuery({
    queryKey: ["organization-active-scan-jobs", organization.slug],
    initialPageParam: 0,
    queryFn: ({ pageParam }) =>
      api.listOrganizationActiveScanJobs(organization.slug, {
        limit: 100,
        offset: pageParam,
      }),
    getNextPageParam: (lastPage) =>
      lastPage.has_more ? lastPage.offset + lastPage.limit : undefined,
    refetchInterval: 10_000,
  });
  const pages = jobsQuery.data?.pages ?? [];
  const jobs = pages.flatMap((page) => page.items);
  const activeWorkerCount = pages[0]?.active_worker_count ?? 0;
  const jobsByWorker = new Map<string, ActiveScanJob[]>();
  for (const item of jobs) {
    if (!item.worker_id) continue;
    const workerJobs = jobsByWorker.get(item.worker_id) ?? [];
    workerJobs.push(item);
    jobsByWorker.set(item.worker_id, workerJobs);
  }
  const workers = Array.from(jobsByWorker.entries());

  return (
    <div
      data-testid="scanner-operations-tab"
      style={{ display: "flex", flexDirection: "column", gap: 16 }}
    >
      <ScannerWorkersSection
        organizationName={organization.name}
        organizationSlug={organization.slug}
        activeWorkerCount={activeWorkerCount}
        workers={workers}
        isPending={jobsQuery.isPending}
        isError={jobsQuery.isError}
      />
      <ActiveScanJobsSection
        organizationSlug={organization.slug}
        jobs={jobs}
        isPending={jobsQuery.isPending}
        isError={jobsQuery.isError}
        isFetching={jobsQuery.isFetching}
        hasNextPage={jobsQuery.hasNextPage}
        isFetchingNextPage={jobsQuery.isFetchingNextPage}
        onRefresh={() => void jobsQuery.refetch()}
        onLoadMore={() => void jobsQuery.fetchNextPage()}
      />
    </div>
  );
}

function ScannerWorkersSection({
  organizationName,
  organizationSlug,
  activeWorkerCount,
  workers,
  isPending,
  isError,
}: {
  organizationName: string;
  organizationSlug: string;
  activeWorkerCount: number;
  workers: Array<[string, ActiveScanJob[]]>;
  isPending: boolean;
  isError: boolean;
}) {
  return (
    <section className="cc-card" data-testid="scanner-workers-section">
      <header style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 12 }}>
        <div>
          <h2 style={{ margin: 0, fontSize: 14, color: "var(--text-strong)" }}>
            Workers d’analyse
          </h2>
          <p style={{ margin: "4px 0 0", color: "var(--text-muted)", fontSize: 12 }}>
            Workers tenant un ScanJob en cours dans {organizationName}.
          </p>
        </div>
        <span className="cc-chip" data-testid="scanner-worker-count">
          {isPending || isError ? "—" : activeWorkerCount}
        </span>
      </header>

      {isPending ? (
        <p role="status" style={{ margin: "12px 0 0", color: "var(--text-muted)", fontSize: 12 }}>
          Chargement des workers…
        </p>
      ) : isError ? (
        <p role="alert" style={{ margin: "12px 0 0", color: "var(--st-open-fg)", fontSize: 12 }}>
          Impossible de charger les workers d’analyse.
        </p>
      ) : activeWorkerCount === 0 ? (
        <p
          role="status"
          data-testid="scanner-workers-empty"
          style={{ margin: "12px 0 0", color: "var(--text-muted)", fontSize: 12 }}
        >
          Aucun worker ne traite actuellement de ScanJob.
        </p>
      ) : (
        <ul
          data-testid="scanner-worker-list"
          style={{ listStyle: "none", padding: 0, margin: "12px 0 0", display: "grid", gap: 8 }}
        >
          {workers.map(([workerId, workerJobs]) => (
            <li
              key={workerId}
              className="cc-card"
              data-testid={`scanner-worker-${workerId}`}
              style={{ display: "flex", flexDirection: "column", gap: 8 }}
            >
              <h3 style={{ margin: 0, fontSize: 12, color: "var(--text-strong)" }}>
                {workerId} · {workerJobs.length} job(s)
              </h3>
              <ul style={{ margin: 0, paddingLeft: 18, display: "grid", gap: 6 }}>
                {workerJobs.map((item) => (
                  <li key={item.job.id} style={{ color: "var(--text-secondary)", fontSize: 12 }}>
                    <a href={ephorProjectHref(organizationSlug, item.project_slug)}>
                      {item.project_name}
                    </a>{" "}
                    <span className="font-mono">{gitReferenceLabel(item.job.git_ref)}</span>
                    <span style={{ color: "var(--text-muted)" }}>
                      {" "}
                      · lease {formatTimestamp(item.worker_heartbeat_at ?? item.job.updated_at)}
                    </span>
                  </li>
                ))}
              </ul>
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}

function ActiveScanJobsSection({
  organizationSlug,
  jobs,
  isPending,
  isError,
  isFetching,
  hasNextPage,
  isFetchingNextPage,
  onRefresh,
  onLoadMore,
}: {
  organizationSlug: string;
  jobs: ActiveScanJob[];
  isPending: boolean;
  isError: boolean;
  isFetching: boolean;
  hasNextPage: boolean;
  isFetchingNextPage: boolean;
  onRefresh: () => void;
  onLoadMore: () => void;
}) {
  return (
    <section className="cc-card" data-testid="organization-scan-jobs-section">
      <header style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 12 }}>
        <h2
          style={{
            margin: 0,
            fontSize: 14,
            color: "var(--text-strong)",
            display: "flex",
            alignItems: "center",
            gap: 7,
          }}
        >
          <Activity size={15} aria-hidden="true" />
          Analyses en cours
        </h2>
        <button
          type="button"
          className="cc-btn"
          data-testid="refresh-organization-scan-jobs"
          onClick={onRefresh}
          disabled={isFetching}
        >
          <RefreshCw size={12} className={isFetching ? "cc-spin" : undefined} />
          Actualiser
        </button>
      </header>

      {isPending ? (
        <p role="status" style={{ margin: "12px 0 0", color: "var(--text-muted)", fontSize: 12 }}>
          Chargement des analyses…
        </p>
      ) : isError ? (
        <p role="alert" style={{ margin: "12px 0 0", color: "var(--st-open-fg)", fontSize: 12 }}>
          Impossible de charger les analyses de cette organisation.
        </p>
      ) : jobs.length === 0 ? (
        <p
          role="status"
          data-testid="organization-scan-jobs-empty"
          style={{ margin: "12px 0 0", color: "var(--text-muted)", fontSize: 12 }}
        >
          Aucune analyse serveur en attente ou en cours.
        </p>
      ) : (
        <ul
          data-testid="organization-scan-jobs-list"
          style={{ listStyle: "none", padding: 0, margin: "12px 0 0", display: "grid", gap: 8 }}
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
                <a className="cc-btn" href={ephorProjectHref(organizationSlug, project_slug)}>
                  {project_name} <ArrowUpRight size={12} aria-hidden="true" />
                </a>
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

      {hasNextPage && (
        <button
          type="button"
          className="cc-btn"
          data-testid="load-more-organization-scan-jobs"
          style={{ marginTop: 10 }}
          disabled={isFetchingNextPage}
          onClick={onLoadMore}
        >
          {isFetchingNextPage ? "Chargement…" : "Afficher plus"}
        </button>
      )}
    </section>
  );
}
