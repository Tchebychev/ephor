import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { CheckCircle2, Clock, GitBranch, Loader2, Play, RefreshCw, Tag } from "lucide-react";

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
}

function scanStatusMeta(status: GitReferenceScanStatus): {
  label: string;
  className: string;
  icon: "clock" | "running" | "scanned" | null;
} {
  switch (status) {
    case "never":
      return {
        label: "Aucune analyse",
        className: "cc-conn-badge cc-conn-badge-untested",
        icon: null,
      };
    case "queued":
      return { label: "En file", className: "cc-conn-badge cc-conn-badge-untested", icon: "clock" };
    case "running":
      return {
        label: "En cours",
        className: "cc-conn-badge cc-conn-badge-testing",
        icon: "running",
      };
    case "scanned":
      return {
        label: "Analysée",
        className: "cc-conn-badge cc-conn-badge-ok",
        icon: "scanned",
      };
  }
}

interface ReferenceInventoryTableProps {
  items: GitReferenceInventoryItem[];
  defaultRef?: string | null;
  canLaunchScan: boolean;
  scanPending: boolean;
  onScan: (reference: GitReferenceInventoryItem) => void;
}

function ReferenceInventoryTable({
  items,
  defaultRef,
  canLaunchScan,
  scanPending,
  onScan,
}: ReferenceInventoryTableProps) {
  return (
    <div style={{ overflowX: "auto" }}>
      <table
        data-testid="git-reference-inventory-table"
        aria-label="Inventaire des références Git"
        style={{ width: "100%", borderCollapse: "collapse", fontSize: 12 }}
      >
        <thead>
          <tr style={{ borderBottom: "1px solid var(--border-subtle)", textAlign: "left" }}>
            <th scope="col" style={{ padding: "5px 8px", color: "var(--text-dim)" }}>
              Référence
            </th>
            <th scope="col" style={{ padding: "5px 8px", color: "var(--text-dim)" }}>
              Type
            </th>
            <th scope="col" style={{ padding: "5px 8px", color: "var(--text-dim)" }}>
              Dernière activité
            </th>
            <th scope="col" style={{ padding: "5px 8px", color: "var(--text-dim)" }}>
              État du scan
            </th>
            <th scope="col" style={{ padding: "5px 8px", color: "var(--text-dim)" }}>
              Dernier scan réussi
            </th>
            <th scope="col" style={{ padding: "5px 8px", color: "var(--text-dim)" }}>
              Action
            </th>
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
                style={{ borderBottom: "1px solid var(--border-row)" }}
              >
                <td
                  className="font-mono"
                  style={{ padding: "6px 8px", fontSize: 11.5, whiteSpace: "nowrap" }}
                >
                  {reference.name}
                  {reference.git_ref === defaultRef && (
                    <span
                      className="cc-conn-badge cc-conn-badge-untested"
                      style={{ marginLeft: 6 }}
                    >
                      Par défaut
                    </span>
                  )}
                </td>
                <td style={{ padding: "6px 8px", whiteSpace: "nowrap" }}>
                  <span style={{ display: "inline-flex", alignItems: "center", gap: 5 }}>
                    <KindIcon size={12} aria-hidden="true" />
                    {reference.kind === "branch" ? "Branche" : "Tag"}
                  </span>
                </td>
                <td
                  data-testid={`reference-activity-${reference.kind}-${reference.name}`}
                  style={{ padding: "6px 8px", color: "var(--text-muted)", whiteSpace: "nowrap" }}
                >
                  {formatTimestamp(reference.last_activity_at)}
                </td>
                <td style={{ padding: "6px 8px", whiteSpace: "nowrap" }}>
                  <span className={status.className}>
                    {status.icon === "clock" && <Clock size={11} aria-hidden="true" />}
                    {status.icon === "running" && (
                      <Loader2 size={11} className="cc-spin" aria-hidden="true" />
                    )}
                    {status.icon === "scanned" && <CheckCircle2 size={11} aria-hidden="true" />}
                    {status.label}
                  </span>
                </td>
                <td style={{ padding: "6px 8px", color: "var(--text-muted)", whiteSpace: "nowrap" }}>
                  {formatTimestamp(reference.last_scanned_at)}
                </td>
                <td style={{ padding: "6px 8px", whiteSpace: "nowrap" }}>
                  {canLaunchScan ? (
                    <button
                      type="button"
                      className="cc-btn"
                      data-testid={`scan-reference-${reference.kind}-${reference.name}`}
                      aria-label={`Analyser ${gitReferenceLabel(reference.git_ref)}`}
                      disabled={scanPending || active}
                      onClick={() => onScan(reference)}
                      style={{ padding: "2px 7px", fontSize: 11 }}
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
                      {active ? status.label : "Analyser"}
                    </button>
                  ) : (
                    <span aria-label="Analyse serveur indisponible">—</span>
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
}: ProjectGitReferencesInventoryProps) {
  const queryClient = useQueryClient();
  const projectRole = effectiveProjectRole(me, organization.id, project.id);
  const canTrigger = roleSatisfies(projectRole, "developer");
  const [referenceToScan, setReferenceToScan] = useState<GitReferenceInventoryItem | null>(null);
  const [feedback, setFeedback] = useState<{ kind: "ok" | "err"; text: string } | null>(null);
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
  const canLaunchScan = canTrigger && project.server_scan_eligible === true;

  return (
    <section
      data-testid="project-git-reference-inventory"
      aria-labelledby="project-git-reference-inventory-heading"
      style={{ display: "flex", flexDirection: "column", gap: 10 }}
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
          <h3
            id="project-git-reference-inventory-heading"
            style={{ margin: 0, color: "var(--text-strong)", fontSize: 13 }}
          >
            Références accessibles
          </h3>
          <span style={{ color: "var(--text-muted)", fontSize: 11.5 }}>
            {inventory
              ? `${inventory.total} référence${inventory.total === 1 ? "" : "s"} du dépôt`
              : "Branches et tags du dépôt"}
          </span>
        </div>
        <button
          type="button"
          className="cc-btn"
          data-testid="refresh-git-reference-inventory"
          disabled={inventoryQuery.isFetching}
          onClick={() => void inventoryQuery.refetch()}
          style={{ padding: "4px 9px", fontSize: 11.5 }}
        >
          <RefreshCw size={12} aria-hidden="true" />
          {inventoryQuery.isFetching ? "Actualisation…" : "Actualiser"}
        </button>
      </div>

      {!canLaunchScan && (
        <p style={{ margin: 0, color: "var(--text-muted)", fontSize: 11.5 }}>
          {!project.server_scan_eligible
            ? "L’analyse serveur n’est pas activée pour ce projet."
            : "Lecture seule : le rôle Developer est requis pour lancer une analyse."}
        </p>
      )}

      {inventoryQuery.isPending && (
        <div role="status" aria-busy="true" style={{ color: "var(--text-muted)", fontSize: 12 }}>
          Chargement des références Git…
        </div>
      )}

      {inventoryQuery.isError && (
        <div
          role="alert"
          data-testid="git-reference-inventory-error"
          style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap", fontSize: 12 }}
        >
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
            style={{ padding: "2px 7px", fontSize: 11 }}
          >
            Réessayer
          </button>
        </div>
      )}

      {inventory && inventory.items.length === 0 && (
        <div role="status" style={{ color: "var(--text-muted)", fontSize: 12 }}>
          Aucune branche ni aucun tag accessible dans le dépôt lié.
        </div>
      )}

      {inventory && inventory.items.length > 0 && (
        <ReferenceInventoryTable
          items={inventory.items}
          defaultRef={inventory.default_ref}
          canLaunchScan={canLaunchScan}
          scanPending={scanMutation.isPending}
          onScan={(reference) => {
            setFeedback(null);
            setReferenceToScan(reference);
          }}
        />
      )}

      {feedback && (
        <p
          className="cc-wizard-feedback"
          role={feedback.kind === "err" ? "alert" : "status"}
          data-testid="git-reference-scan-feedback"
          style={{ margin: 0 }}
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
