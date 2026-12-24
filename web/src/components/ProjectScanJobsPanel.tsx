import { useMemo, useRef, useState, type KeyboardEvent } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  CheckCircle2,
  Clock,
  Loader2,
  Play,
  RefreshCw,
  X,
  XCircle,
} from "lucide-react";

import { api, ApiClientError } from "../api/client";
import { ConfirmDialog } from "./ConfirmDialog";
import { ProjectGitReferencesInventory } from "./ProjectGitReferencesInventory";
import { ProjectScanSchedulesSection } from "./ProjectScanSchedulesSection";
import type {
  AuthMeResponse,
  Organization,
  ProjectResponse,
  ScanJobResponse,
  ScanJobStatus,
  ScanJobTrigger,
} from "../types/domain";
import {
  effectiveProjectRole,
  formatTimestamp,
  gitReferenceLabel,
  roleSatisfies,
} from "../types/domain";

interface ProjectScanJobsPanelProps {
  me: AuthMeResponse;
  organization: Organization;
  project: ProjectResponse;
  onSelectGitRef?: (gitRef: string) => void;
}

type ProjectScanJobsTab = "jobs" | "schedules" | "references";

const PROJECT_SCAN_JOBS_TABS: readonly ProjectScanJobsTab[] = [
  "jobs",
  "schedules",
  "references",
];

function statusMeta(status: ScanJobStatus): { label: string; className: string } {
  switch (status) {
    case "queued":
      return { label: "En file", className: "cc-conn-badge cc-conn-badge-untested" };
    case "running":
      return { label: "En cours", className: "cc-conn-badge cc-conn-badge-testing" };
    case "succeeded":
      return { label: "Réussi", className: "cc-conn-badge cc-conn-badge-ok" };
    case "failed":
      return { label: "Échec", className: "cc-conn-badge cc-conn-badge-error" };
    case "cancelled":
      return { label: "Annulé", className: "cc-conn-badge cc-conn-badge-untested" };
  }
}

function triggerLabel(trigger: ScanJobTrigger): string {
  switch (trigger) {
    case "manual":
      return "Manuel";
    case "schedule":
      return "Planifié";
    case "import":
      return "Import";
  }
}

export function ProjectScanJobsPanel({
  me,
  organization,
  project,
  onSelectGitRef,
}: ProjectScanJobsPanelProps) {
  const queryClient = useQueryClient();
  const projectRole = effectiveProjectRole(me, organization.id, project.id);
  const canTrigger = roleSatisfies(projectRole, "developer");
  const canManageSchedules = roleSatisfies(projectRole, "security_lead");

  const [activeTab, setActiveTab] = useState<ProjectScanJobsTab>("jobs");
  const tabRefs = useRef<Record<ProjectScanJobsTab, HTMLButtonElement | null>>({
    jobs: null,
    schedules: null,
    references: null,
  });
  const [refKind, setRefKind] = useState<"branch" | "tag">("branch");
  const [branchName, setBranchName] = useState(project.default_branch);
  const [tagName, setTagName] = useState("");
  const [selectedPillars, setSelectedPillars] = useState<Record<"sast" | "sca" | "secrets", boolean>>({
    sast: true,
    sca: true,
    secrets: true,
  });
  const [feedback, setFeedback] = useState<{ kind: "ok" | "err"; text: string } | null>(null);
  const [jobToCancel, setJobToCancel] = useState<ScanJobResponse | null>(null);

  const handleTabKeyDown = (
    event: KeyboardEvent<HTMLButtonElement>,
    currentTab: ProjectScanJobsTab,
  ) => {
    const currentIndex = PROJECT_SCAN_JOBS_TABS.indexOf(currentTab);
    let nextTab: ProjectScanJobsTab | undefined;
    if (event.key === "ArrowRight") {
      nextTab = PROJECT_SCAN_JOBS_TABS[(currentIndex + 1) % PROJECT_SCAN_JOBS_TABS.length];
    } else if (event.key === "ArrowLeft") {
      nextTab =
        PROJECT_SCAN_JOBS_TABS[
          (currentIndex + PROJECT_SCAN_JOBS_TABS.length - 1) % PROJECT_SCAN_JOBS_TABS.length
        ];
    } else if (event.key === "Home") {
      nextTab = PROJECT_SCAN_JOBS_TABS[0];
    } else if (event.key === "End") {
      nextTab = PROJECT_SCAN_JOBS_TABS[PROJECT_SCAN_JOBS_TABS.length - 1];
    }

    if (nextTab) {
      event.preventDefault();
      tabRefs.current[nextTab]?.focus();
    }
  };

  const chosenPillars = (["sast", "sca", "secrets"] as const).filter((p) => selectedPillars[p]);
  const availableBranches = useMemo(() => {
    const names = new Set([
      project.default_branch,
      ...project.tracked_branches.map((branch) => branch.name),
    ]);
    return [...names].sort((a, b) => {
      if (a === project.default_branch) return -1;
      if (b === project.default_branch) return 1;
      return a.localeCompare(b);
    });
  }, [project.default_branch, project.tracked_branches]);

  const jobsQuery = useQuery({
    queryKey: ["project-scan-jobs", organization.slug, project.slug],
    queryFn: () => api.listScanJobs(organization.slug, project.slug, { limit: 20 }),
    refetchInterval: (query) => {
      const data = query.state.data;
      const hasActive = data?.some((j) => j.status === "queued" || j.status === "running");
      return hasActive ? 2500 : false;
    },
  });

  const triggerMutation = useMutation({
    mutationFn: () => {
      if (chosenPillars.length === 0) {
        throw new Error("Sélectionnez au moins un pilier (SAST, SCA ou Secrets).");
      }
      if (refKind === "tag" && !tagName.trim()) {
        throw new Error("Indiquez un nom de tag explicite lorsque le type vaut « Tag ».");
      }
      return api.createScanJob(organization.slug, project.slug, {
        ref_kind: refKind,
        ref_name: (refKind === "branch" ? branchName : tagName).trim() || null,
        pillars: chosenPillars,
      });
    },
    onSuccess: (job) => {
      setFeedback({
        kind: "ok",
        text: `Analyse serveur en file (${gitReferenceLabel(job.git_ref)}).`,
      });
      void queryClient.invalidateQueries({
        queryKey: ["project-scan-jobs", organization.slug, project.slug],
      });
    },
    onError: (err) => {
      setFeedback({
        kind: "err",
        text:
          err instanceof ApiClientError || err instanceof Error
            ? err.message
            : "Impossible de lancer l’analyse serveur.",
      });
    },
  });

  const cancelMutation = useMutation({
    mutationFn: (jobId: string) => api.cancelScanJob(organization.slug, project.slug, jobId),
    onSuccess: (job) => {
      setJobToCancel(null);
      setFeedback({
        kind: "ok",
        text:
          job.status === "cancelled"
            ? "Analyse serveur annulée."
            : "Demande d’annulation transmise au Scanner.",
      });
      void queryClient.invalidateQueries({
        queryKey: ["project-scan-jobs", organization.slug, project.slug],
      });
    },
    onError: (err) => {
      setJobToCancel(null);
      setFeedback({
        kind: "err",
        text:
          err instanceof ApiClientError || err instanceof Error
            ? err.message
            : "Impossible d’annuler cette analyse.",
      });
    },
  });

  const jobs: ScanJobResponse[] = jobsQuery.data ?? [];
  const activeCount = jobs.filter((j) => j.status === "queued" || j.status === "running").length;

  return (
    <section
      data-testid="project-scan-jobs-panel"
      aria-labelledby="project-scan-jobs-heading"
      style={{
        display: "flex",
        flex: 1,
        flexDirection: "column",
        gap: 12,
        minHeight: 0,
        overflowY: "auto",
        padding: "14px 16px",
        background: "var(--bg-canvas)",
      }}
    >
      <div
        style={{
          display: "flex",
          alignItems: "center",
          justifyContent: "space-between",
          gap: 10,
          flexWrap: "wrap",
        }}
      >
        <div>
          <h2
            id="project-scan-jobs-heading"
            style={{ margin: 0, color: "var(--text-strong)", fontSize: 15 }}
          >
            Analyses serveur
          </h2>
          <span style={{ color: "var(--text-muted)", fontSize: 11.5 }}>
            {jobs.length} ScanJob(s)
          </span>
          {activeCount > 0 && (
            <span className="cc-conn-badge cc-conn-badge-testing" style={{ marginLeft: 8 }}>
              <Loader2 size={11} className="cc-spin" aria-hidden="true" />
              {activeCount} en cours
            </span>
          )}
        </div>

        <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
          {canTrigger && project.server_scan_eligible ? (
            <button
              type="button"
              className="cc-btn cc-btn-primary"
              data-testid="trigger-server-scan-btn"
              disabled={triggerMutation.isPending}
              onClick={() => {
                setFeedback(null);
                triggerMutation.mutate();
              }}
              style={{ padding: "4px 10px", fontSize: 12 }}
            >
              <Play size={12} />
              {triggerMutation.isPending ? "Déclenchement…" : "Analyser maintenant"}
            </button>
          ) : (
            <span
              data-testid="server-scan-unavailable-hint"
              style={{ fontSize: 11.5, color: "var(--text-muted)" }}
            >
              {project.server_scan_eligible
                ? "Lecture seule (rôle Developer requis pour lancer une analyse)"
                : "Analyse serveur non activée sur ce projet (mode Push CI)"}
            </span>
          )}
        </div>
      </div>

      <div
        id="project-scan-jobs-body"
        style={{
          display: "flex",
          flexDirection: "column",
          gap: 10,
        }}
      >
          <div
            role="tablist"
            aria-labelledby="project-scan-jobs-heading"
            aria-orientation="horizontal"
            style={{ display: "flex", gap: 6 }}
          >
            <button
              type="button"
              id="project-scan-jobs-tab"
              ref={(element) => {
                tabRefs.current.jobs = element;
              }}
              role="tab"
              aria-selected={activeTab === "jobs"}
              aria-controls="project-scan-jobs-panel"
              tabIndex={activeTab === "jobs" ? 0 : -1}
              className={`cc-btn ${activeTab === "jobs" ? "cc-btn-primary" : ""}`}
              data-testid="project-scan-jobs-tab"
              onClick={() => setActiveTab("jobs")}
              onKeyDown={(event) => handleTabKeyDown(event, "jobs")}
              style={{ padding: "3px 9px", fontSize: 11.5 }}
            >
              Historique des ScanJobs ({jobs.length})
            </button>
            <button
              type="button"
              id="project-scan-schedules-tab"
              ref={(element) => {
                tabRefs.current.schedules = element;
              }}
              role="tab"
              aria-selected={activeTab === "schedules"}
              aria-controls="project-scan-schedules-panel"
              tabIndex={activeTab === "schedules" ? 0 : -1}
              className={`cc-btn ${activeTab === "schedules" ? "cc-btn-primary" : ""}`}
              data-testid="project-scan-schedules-tab"
              onClick={() => setActiveTab("schedules")}
              onKeyDown={(event) => handleTabKeyDown(event, "schedules")}
              style={{ padding: "3px 9px", fontSize: 11.5 }}
            >
              Planifications (Cron)
            </button>
            <button
              type="button"
              id="project-git-reference-inventory-tab"
              ref={(element) => {
                tabRefs.current.references = element;
              }}
              role="tab"
              aria-selected={activeTab === "references"}
              aria-controls="project-git-reference-inventory-panel"
              tabIndex={activeTab === "references" ? 0 : -1}
              className={`cc-btn ${activeTab === "references" ? "cc-btn-primary" : ""}`}
              data-testid="project-reference-inventory-tab"
              onClick={() => setActiveTab("references")}
              onKeyDown={(event) => handleTabKeyDown(event, "references")}
              style={{ padding: "3px 9px", fontSize: 11.5 }}
            >
              Références Git
            </button>
          </div>

          <div
            id="project-scan-jobs-panel"
            role="tabpanel"
            aria-labelledby="project-scan-jobs-tab"
            tabIndex={0}
            hidden={activeTab !== "jobs"}
          >
            {activeTab === "jobs" && (
              <>
          {canTrigger && project.server_scan_eligible && (
            <form
              data-testid="trigger-scan-job-form"
              onSubmit={(e) => {
                e.preventDefault();
                setFeedback(null);
                triggerMutation.mutate();
              }}
              style={{
                display: "flex",
                alignItems: "flex-end",
                gap: 8,
                flexWrap: "wrap",
                padding: "8px 10px",
                borderRadius: 6,
                border: "1px solid var(--border-subtle)",
                background: "var(--bg-canvas)",
              }}
            >
              <label style={{ display: "flex", flexDirection: "column", gap: 3, fontSize: 11.5 }}>
                Type de référence
                <select
                  className="cc-input"
                  data-testid="scan-job-ref-kind-select"
                  value={refKind}
                  onChange={(e) => setRefKind(e.target.value as "branch" | "tag")}
                  style={{ height: 30, fontSize: 12 }}
                >
                  <option value="branch">Branche</option>
                  <option value="tag">Tag</option>
                </select>
              </label>
              <label style={{ display: "flex", flexDirection: "column", gap: 3, fontSize: 11.5 }}>
                {refKind === "tag"
                  ? "Nom du tag (requis)"
                  : "Branche à analyser"}
                {refKind === "tag" ? (
                  <input
                    className="cc-input font-mono"
                    data-testid="scan-job-ref-name-input"
                    placeholder="ex. v1.2.3"
                    required
                    value={tagName}
                    onChange={(e) => setTagName(e.target.value)}
                    style={{ height: 30, fontSize: 12, width: 210 }}
                  />
                ) : (
                  <select
                    className="cc-input font-mono"
                    data-testid="scan-job-ref-name-input"
                    value={branchName}
                    onChange={(e) => setBranchName(e.target.value)}
                    style={{ height: 30, fontSize: 12, width: 210 }}
                  >
                    {availableBranches.map((branch) => (
                      <option key={branch} value={branch}>
                        {branch}
                        {branch === project.default_branch ? " (par défaut)" : ""}
                      </option>
                    ))}
                  </select>
                )}
              </label>
              <fieldset
                style={{
                  border: "none",
                  margin: 0,
                  padding: 0,
                  display: "flex",
                  alignItems: "center",
                  gap: 8,
                  height: 30,
                  fontSize: 12,
                }}
              >
                <legend className="sr-only">Piliers à analyser</legend>
                {(
                  [
                    ["sast", "SAST"],
                    ["sca", "SCA"],
                    ["secrets", "Secrets"],
                  ] as const
                ).map(([key, label]) => (
                  <label
                    key={key}
                    style={{ display: "inline-flex", alignItems: "center", gap: 4 }}
                  >
                    <input
                      type="checkbox"
                      data-testid={`scan-job-pillar-${key}`}
                      checked={selectedPillars[key]}
                      onChange={(e) =>
                        setSelectedPillars((prev) => ({ ...prev, [key]: e.target.checked }))
                      }
                    />
                    {label}
                  </label>
                ))}
              </fieldset>
              <button
                type="submit"
                className="cc-btn cc-btn-primary"
                data-testid="scan-job-submit-btn"
                disabled={triggerMutation.isPending || chosenPillars.length === 0}
                style={{ height: 30, fontSize: 12 }}
              >
                <Play size={12} /> Lancer l’analyse
              </button>
              <button
                type="button"
                className="cc-btn"
                onClick={() => void jobsQuery.refetch()}
                disabled={jobsQuery.isFetching}
                style={{ height: 30, fontSize: 12 }}
              >
                <RefreshCw size={12} /> Actualiser
              </button>
            </form>
          )}

          {feedback && (
            <p
              className="cc-wizard-feedback"
              role={feedback.kind === "err" ? "alert" : "status"}
              data-testid="scan-job-feedback"
              style={{ margin: 0 }}
            >
              {feedback.text}
            </p>
          )}

          {jobs.length === 0 ? (
            <div style={{ fontSize: 12, color: "var(--text-muted)" }}>
              Aucune analyse serveur enregistrée pour ce projet.
            </div>
          ) : (
            <div style={{ overflowX: "auto" }}>
              <table
                data-testid="scan-jobs-table"
                style={{ width: "100%", borderCollapse: "collapse", fontSize: 12 }}
              >
                <thead>
                  <tr style={{ borderBottom: "1px solid var(--border-subtle)", textAlign: "left" }}>
                    <th style={{ padding: "5px 8px", color: "var(--text-dim)" }}>Statut</th>
                    <th style={{ padding: "5px 8px", color: "var(--text-dim)" }}>Référence</th>
                    <th style={{ padding: "5px 8px", color: "var(--text-dim)" }}>Déclencheur</th>
                    <th style={{ padding: "5px 8px", color: "var(--text-dim)" }}>Commit</th>
                    <th style={{ padding: "5px 8px", color: "var(--text-dim)" }}>Créé le</th>
                    <th style={{ padding: "5px 8px", color: "var(--text-dim)" }}>Détails</th>
                  </tr>
                </thead>
                <tbody>
                  {jobs.map((job) => {
                    const meta = statusMeta(job.status);
                    return (
                      <tr
                        key={job.id}
                        data-testid={`scan-job-row-${job.id}`}
                        style={{ borderBottom: "1px solid var(--border-row)" }}
                      >
                        <td style={{ padding: "6px 8px" }}>
                          <span className={meta.className}>
                            {job.status === "running" && (
                              <Loader2 size={11} className="cc-spin" aria-hidden="true" />
                            )}
                            {job.status === "succeeded" && (
                              <CheckCircle2 size={11} aria-hidden="true" />
                            )}
                            {job.status === "failed" && <XCircle size={11} aria-hidden="true" />}
                            {job.status === "queued" && <Clock size={11} aria-hidden="true" />}
                            {meta.label}
                          </span>
                        </td>
                        <td className="font-mono" style={{ padding: "6px 8px", fontSize: 11.5 }}>
                          {gitReferenceLabel(job.git_ref)}
                        </td>
                        <td style={{ padding: "6px 8px" }}>{triggerLabel(job.trigger_kind)}</td>
                        <td className="font-mono" style={{ padding: "6px 8px", fontSize: 11.5 }}>
                          {job.resolved_commit_sha ? job.resolved_commit_sha.slice(0, 7) : "—"}
                        </td>
                        <td style={{ padding: "6px 8px", color: "var(--text-muted)", fontSize: 11.5 }}>
                          {formatTimestamp(job.created_at)}
                        </td>
                        <td style={{ padding: "6px 8px", fontSize: 11.5 }}>
                          <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
                            {job.status === "failed" && job.error_message ? (
                              <span style={{ color: "var(--st-open-fg)" }}>{job.error_message}</span>
                            ) : job.status === "succeeded" && onSelectGitRef ? (
                              <button
                                type="button"
                                className="cc-btn"
                                style={{ padding: "2px 7px", fontSize: 11 }}
                                onClick={() => {
                                  onSelectGitRef(job.git_ref);
                                  void queryClient.invalidateQueries({ queryKey: ["alerts"] });
                                  void queryClient.invalidateQueries({
                                    queryKey: ["project-git-refs", organization.slug, project.slug],
                                  });
                                }}
                              >
                                Voir les alertes
                              </button>
                            ) : (
                              <span style={{ color: "var(--text-muted)" }}>
                                {job.requested_pillars.join(", ")}
                              </span>
                            )}
                            {canTrigger && (job.status === "queued" || job.status === "running") && (
                              <button
                                type="button"
                                className="cc-btn cc-btn-danger"
                                data-testid={`cancel-scan-job-${job.id}`}
                                disabled={cancelMutation.isPending}
                                onClick={() => setJobToCancel(job)}
                                style={{ padding: "2px 7px", fontSize: 11 }}
                              >
                                <X size={10} /> Annuler
                              </button>
                            )}
                          </div>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
              </>
            )}
          </div>

          <div
            id="project-scan-schedules-panel"
            role="tabpanel"
            aria-labelledby="project-scan-schedules-tab"
            tabIndex={0}
            hidden={activeTab !== "schedules"}
          >
            {activeTab === "schedules" && (
              <ProjectScanSchedulesSection
                organization={organization}
                project={project}
                canManage={canManageSchedules}
              />
            )}
          </div>

          <div
            id="project-git-reference-inventory-panel"
            role="tabpanel"
            aria-labelledby="project-git-reference-inventory-tab"
            tabIndex={0}
            hidden={activeTab !== "references"}
          >
            {activeTab === "references" && (
              <ProjectGitReferencesInventory
                organization={organization}
                project={project}
                canTrigger={canTrigger}
              />
            )}
          </div>
        </div>

      <ConfirmDialog
        open={Boolean(jobToCancel)}
        title="Annuler cette analyse serveur ?"
        description={
          jobToCancel ? (
            <>
              L’analyse sur <code className="font-mono">{jobToCancel.git_ref}</code> sera
              interrompue et son espace de travail temporaire sera purgé.
            </>
          ) : null
        }
        confirmLabel="Annuler l’analyse"
        pendingLabel="Annulation…"
        pending={cancelMutation.isPending}
        onCancel={() => setJobToCancel(null)}
        onConfirm={() => {
          if (jobToCancel) cancelMutation.mutate(jobToCancel.id);
        }}
      />
    </section>
  );
}
