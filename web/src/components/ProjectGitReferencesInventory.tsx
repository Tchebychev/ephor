import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  CheckCircle2,
  Clock,
  GitBranch,
  Loader2,
  Play,
  RefreshCw,
  Search,
  Tag,
} from "lucide-react";

import { api } from "../api/client";
import type {
  AuthMeResponse,
  GitReferenceInventoryItem,
  GitReferenceScanStatus,
  Organization,
  ProjectResponse,
} from "../types/domain";
import {
  effectiveProjectRole,
  formatTimestamp,
  gitReferenceLabel,
  roleSatisfies,
} from "../types/domain";
import { ConfirmDialog } from "./ConfirmDialog";

interface ProjectGitReferencesInventoryProps {
  me: AuthMeResponse;
  organization: Organization;
  project: ProjectResponse;
  activeGitRef: string | null;
  onSelectGitRef: (gitRef: string) => void;
}

function scanStatusMeta(status: GitReferenceScanStatus): {
  label: string;
  className: string;
  icon: "clock" | "running" | "scanned" | null;
} {
  switch (status) {
    case "never":
      return {
        label: "Jamais analysée",
        className: "cc-git-reference-status cc-git-reference-status-never",
        icon: null,
      };
    case "queued":
      return {
        label: "En file",
        className: "cc-git-reference-status cc-git-reference-status-queued",
        icon: "clock",
      };
    case "running":
      return {
        label: "En cours",
        className: "cc-git-reference-status cc-git-reference-status-queued",
        icon: "running",
      };
    case "scanned":
      return {
        label: "Scan réussi",
        className: "cc-git-reference-status cc-git-reference-status-scanned",
        icon: "scanned",
      };
  }
}

interface ReferenceInventoryTableProps {
  items: GitReferenceInventoryItem[];
  defaultRef?: string | null;
  activeGitRef: string | null;
  canLaunchScan: boolean;
  scanPending: boolean;
  onSelectGitRef: (gitRef: string) => void;
  onScan: (reference: GitReferenceInventoryItem) => void;
}

function ReferenceInventoryTable({
  items,
  defaultRef,
  activeGitRef,
  canLaunchScan,
  scanPending,
  onSelectGitRef,
  onScan,
}: ReferenceInventoryTableProps) {
  return (
    <div className="cc-git-reference-inventory-table-wrap">
      <table
        className="cc-git-reference-inventory-table"
        data-testid="git-reference-inventory-table"
        aria-label="Inventaire des références Git"
      >
        <thead>
          <tr>
            <th scope="col">Référence</th>
            <th scope="col">Type</th>
            <th scope="col">Dernière analyse</th>
            <th scope="col">Dernière activité</th>
            <th scope="col">État</th>
            <th scope="col">Action</th>
          </tr>
        </thead>
        <tbody>
          {items.map((reference) => {
            const status = scanStatusMeta(reference.scan_status);
            const active = reference.scan_status === "queued" || reference.scan_status === "running";
            const KindIcon = reference.kind === "branch" ? GitBranch : Tag;

            return (
              <tr
                key={reference.git_ref}
                data-testid={`git-reference-row-${reference.kind}-${reference.name}`}
                data-active={reference.git_ref === activeGitRef}
              >
                <td>
                  <button
                    type="button"
                    className="cc-git-reference-pick"
                    data-testid={`select-git-reference-${reference.kind}-${reference.name}`}
                    aria-pressed={reference.git_ref === activeGitRef}
                    onClick={() => onSelectGitRef(reference.git_ref)}
                  >
                    <span className="cc-git-reference-kind">
                      {reference.kind === "branch" ? "Branche" : "Tag"}
                    </span>
                    <strong>{reference.name}</strong>
                  </button>
                  {reference.git_ref === defaultRef && (
                    <span className="cc-git-reference-default">
                      Par défaut
                    </span>
                  )}
                </td>
                <td>
                  <span className="cc-git-reference-type">
                    <KindIcon size={12} aria-hidden="true" />
                    {reference.kind === "branch" ? "Branche" : "Tag"}
                  </span>
                </td>
                <td>{formatTimestamp(reference.last_scanned_at)}</td>
                <td data-testid={`reference-activity-${reference.kind}-${reference.name}`}>
                  {formatTimestamp(reference.last_activity_at)}
                </td>
                <td>
                  <span className={status.className}>
                    {status.icon === "clock" && <Clock size={11} aria-hidden="true" />}
                    {status.icon === "running" && (
                      <Loader2 size={11} className="cc-spin" aria-hidden="true" />
                    )}
                    {status.icon === "scanned" && <CheckCircle2 size={11} aria-hidden="true" />}
                    {status.label}
                  </span>
                </td>
                <td>
                  {canLaunchScan ? (
                    <button
                      type="button"
                      className="cc-btn cc-git-reference-action"
                      data-testid={`scan-reference-${reference.kind}-${reference.name}`}
                      aria-label={`${reference.scan_status === "scanned" ? "Relancer" : "Analyser"} ${gitReferenceLabel(reference.git_ref)}`}
                      disabled={scanPending || active}
                      onClick={() => onScan(reference)}
                    >
                      {active ? (
                        status.icon === "running" ? (
                          <Loader2 size={10} className="cc-spin" aria-hidden="true" />
                        ) : (
                          <Clock size={10} aria-hidden="true" />
                        )
                      ) : (
                        <Play size={10} aria-hidden="true" />
                      )}
                      {active
                        ? status.label
                        : reference.scan_status === "scanned"
                          ? "Relancer"
                          : "Analyser"}
                    </button>
                  ) : (
                    <span className="cc-git-reference-unavailable" aria-label="Analyse serveur indisponible">
                      —
                    </span>
                  )}
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}

export function ProjectGitReferencesInventory({
  me,
  organization,
  project,
  activeGitRef,
  onSelectGitRef,
}: ProjectGitReferencesInventoryProps) {
  const queryClient = useQueryClient();
  const projectRole = effectiveProjectRole(me, organization.id, project.id);
  const canTrigger = roleSatisfies(projectRole, "developer");
  const [referenceToScan, setReferenceToScan] = useState<GitReferenceInventoryItem | null>(null);
  const [feedback, setFeedback] = useState<{ kind: "ok" | "err"; text: string } | null>(null);
  const [search, setSearch] = useState("");
  const [scanFilter, setScanFilter] = useState<"all" | "never" | "scanned">("all");
  const inventoryQueryKey = [
    "project-git-reference-inventory",
    organization.slug,
    project.slug,
  ] as const;

  const inventoryQuery = useQuery({
    queryKey: inventoryQueryKey,
    queryFn: () => api.listGitReferenceInventory(organization.slug, project.slug),
    refetchInterval: (query) =>
      query.state.data?.items.some(
        (item) => item.scan_status === "queued" || item.scan_status === "running",
      )
        ? 2500
        : false,
  });

  const scanMutation = useMutation({
    mutationFn: (reference: GitReferenceInventoryItem) =>
      api.createScanJob(organization.slug, project.slug, {
        ref_kind: reference.kind,
        ref_name: reference.name,
        pillars: ["sast", "sca", "secrets"],
      }),
    onSuccess: async (job) => {
      setReferenceToScan(null);
      setFeedback({
        kind: "ok",
        text: `Analyse serveur en file (${gitReferenceLabel(job.git_ref)}).`,
      });
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: inventoryQueryKey }),
        queryClient.invalidateQueries({
          queryKey: ["project-scan-jobs", organization.slug, project.slug],
        }),
      ]);
    },
    onError: (error) => {
      setReferenceToScan(null);
      setFeedback({
        kind: "err",
        text: error instanceof Error ? error.message : "Impossible de lancer cette analyse.",
      });
    },
  });

  const inventory = inventoryQuery.data;
  const items = inventory?.items ?? [];
  const neverCount = items.filter((item) => item.scan_status === "never").length;
  const activeCount = items.filter(
    (item) => item.scan_status === "queued" || item.scan_status === "running",
  ).length;
  const summary = inventory
    ? `${inventory.total} références · ${neverCount} sans scan${activeCount > 0 ? ` · ${activeCount} en cours` : ""}`
    : "Chargement des références distantes…";
  const normalizedSearch = search.trim().toLocaleLowerCase("fr");
  const filteredItems = items.filter((item) => {
    if (normalizedSearch && !item.name.toLocaleLowerCase("fr").includes(normalizedSearch)) {
      return false;
    }
    if (scanFilter === "never" && item.scan_status !== "never") return false;
    if (scanFilter === "scanned" && item.last_scanned_at === null) return false;
    return true;
  });
  const canLaunchScan = canTrigger && project.server_scan_eligible === true;

  return (
    <section
      data-testid="project-git-reference-inventory"
      aria-labelledby="project-git-reference-inventory-heading"
      className="cc-git-reference-inventory"
    >
      <div className="cc-git-reference-inventory-heading">
        <div>
          <div className="cc-git-reference-inventory-eyebrow">Inventaire du remote</div>
          <h2 id="project-git-reference-inventory-heading">Références Git</h2>
          <p>Branches et tags accessibles sur le dépôt, même sans scan.</p>
        </div>
        <div className="cc-git-reference-inventory-summary" data-testid="git-reference-inventory-summary">
          {inventory && (
            <>
              <span className="cc-git-reference-inventory-sync-dot" aria-hidden="true" />
              <span>Remote synchronisé</span>
            </>
          )}
          <span>{summary}</span>
        </div>
      </div>

      {!canLaunchScan && (
        <p className="cc-git-reference-inventory-hint">
          {!project.server_scan_eligible
            ? "L’analyse serveur n’est pas activée pour ce projet."
            : "Lecture seule : le rôle Developer est requis pour lancer une analyse."}
        </p>
      )}

      {inventory && (
        <div className="cc-git-reference-inventory-panel">
          <div className="cc-git-reference-inventory-toolbar">
            <label className="cc-git-reference-inventory-search">
              <Search size={13} aria-hidden="true" />
              <span className="sr-only">Filtrer les références</span>
              <input
                type="search"
                data-testid="git-reference-inventory-search"
                aria-label="Filtrer les références"
                placeholder="Filtrer branches et tags…"
                value={search}
                onChange={(event) => setSearch(event.target.value)}
              />
            </label>
            <select
              className="cc-input cc-git-reference-inventory-filter"
              data-testid="git-reference-inventory-filter"
              aria-label="Filtrer par analyse"
              value={scanFilter}
              onChange={(event) => setScanFilter(event.target.value as "all" | "never" | "scanned")}
            >
              <option value="all">Toutes les références</option>
              <option value="never">Jamais analysées</option>
              <option value="scanned">Avec un scan réussi</option>
            </select>
            <button
              type="button"
              className="cc-btn"
              data-testid="refresh-git-reference-inventory"
              disabled={inventoryQuery.isFetching}
              onClick={() => void inventoryQuery.refetch()}
            >
              <RefreshCw size={12} aria-hidden="true" />
              {inventoryQuery.isFetching ? "Synchronisation…" : "Synchroniser"}
            </button>
          </div>

          {filteredItems.length > 0 ? (
            <ReferenceInventoryTable
              items={filteredItems}
              defaultRef={inventory.default_ref}
              activeGitRef={activeGitRef}
              canLaunchScan={canLaunchScan}
              scanPending={scanMutation.isPending}
              onSelectGitRef={(gitRef) => {
                onSelectGitRef(gitRef);
                void queryClient.invalidateQueries({ queryKey: ["alerts"] });
                void queryClient.invalidateQueries({
                  queryKey: ["project-git-refs", organization.slug, project.slug],
                });
              }}
              onScan={(reference) => {
                setFeedback(null);
                setReferenceToScan(reference);
              }}
            />
          ) : inventory.items.length === 0 ? (
            <p className="cc-git-reference-inventory-empty">
              Aucune branche ni aucun tag accessible dans le dépôt lié.
            </p>
          ) : (
            <p className="cc-git-reference-inventory-empty" role="status">
              Aucune référence ne correspond à ce filtre.
            </p>
          )}
        </div>
      )}

      {inventoryQuery.isPending && (
        <p role="status" aria-busy="true" className="cc-git-reference-inventory-empty">
          Chargement des références Git…
        </p>
      )}

      {inventoryQuery.isError && (
        <div role="alert" data-testid="git-reference-inventory-error" className="cc-git-reference-inventory-error">
          <span>
            {inventoryQuery.error instanceof Error
              ? inventoryQuery.error.message
              : "Impossible de charger les références Git."}
          </span>
          <button
            type="button"
            className="cc-btn"
            onClick={() => void inventoryQuery.refetch()}
            disabled={inventoryQuery.isFetching}
          >
            Réessayer
          </button>
        </div>
      )}

      {feedback && (
        <p
          className="cc-wizard-feedback"
          role={feedback.kind === "err" ? "alert" : "status"}
          data-testid="git-reference-scan-feedback"
        >
          {feedback.text}
        </p>
      )}

      <ConfirmDialog
        open={Boolean(referenceToScan)}
        title="Lancer une analyse serveur ?"
        description={
          referenceToScan ? (
            <>
              Ephor analysera SAST, SCA et Secrets sur{" "}
              <code className="font-mono">{referenceToScan.git_ref}</code>.
            </>
          ) : null
        }
        confirmLabel="Lancer l’analyse"
        pendingLabel="Lancement…"
        pending={scanMutation.isPending}
        onCancel={() => setReferenceToScan(null)}
        onConfirm={() => {
          if (referenceToScan) scanMutation.mutate(referenceToScan);
        }}
      />
    </section>
  );
}
