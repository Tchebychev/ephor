import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { Download, RefreshCw } from "lucide-react";

import { api } from "../../api/client";
import type { AdminTabProps } from "../../extensions/registry";
import { formatTimestamp } from "../../types/domain";

const PAGE_SIZE = 25;

export function AuditLogTab({ organization }: AdminTabProps) {
  const [actionFilter, setActionFilter] = useState("");
  const [targetTypeFilter, setTargetTypeFilter] = useState("");
  const [offset, setOffset] = useState(0);
  const [exportStatus, setExportStatus] = useState<string | null>(null);

  const logsQuery = useQuery({
    queryKey: ["audit-logs", organization.slug, actionFilter, targetTypeFilter, offset],
    queryFn: () =>
      api.listAuditLogs(organization.slug, {
        action: actionFilter.trim() || undefined,
        target_type: targetTypeFilter || undefined,
        limit: PAGE_SIZE,
        offset,
      }),
  });

  async function handleExportJson() {
    setExportStatus("Export…");
    try {
      const entries = await api.exportAuditLogs(organization.slug, {
        action: actionFilter.trim() || undefined,
        target_type: targetTypeFilter || undefined,
      });
      const blob = new Blob([JSON.stringify(entries, null, 2)], {
        type: "application/json",
      });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `ephor-audit-logs-${organization.slug}.json`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
      setExportStatus(`${entries.length} événement(s) exporté(s).`);
    } catch {
      setExportStatus("Échec de l'export JSON.");
    }
  }

  const page = logsQuery.data;
  const items = page?.items ?? [];
  const total = page?.total ?? 0;

  return (
    <section className="cc-card" data-testid="audit-log-section">
      <div
        style={{
          display: "flex",
          justifyContent: "space-between",
          alignItems: "center",
          flexWrap: "wrap",
          gap: 10,
          marginBottom: 14,
        }}
      >
        <div>
          <h3 style={{ margin: 0, fontSize: 14, color: "var(--text-strong)" }}>
            Journal d&apos;audit sécurité (append-only · {total} entrées)
          </h3>
          <div style={{ fontSize: 11.5, color: "var(--text-muted)", marginTop: 2 }}>
            Connexions, RBAC, jetons API, projets et décisions de triage — exportable en JSON/SIEM.
          </div>
        </div>
        <div style={{ display: "flex", gap: 8, alignItems: "center", flexWrap: "wrap" }}>
          <input
            className="cc-input font-mono"
            data-testid="audit-action-filter"
            placeholder="Action exacte (ex. api_token.created)"
            value={actionFilter}
            onChange={(e) => {
              setActionFilter(e.target.value);
              setOffset(0);
            }}
            style={{ width: 220 }}
          />
          <select
            className="cc-input"
            data-testid="audit-target-filter"
            value={targetTypeFilter}
            onChange={(e) => {
              setTargetTypeFilter(e.target.value);
              setOffset(0);
            }}
          >
            <option value="">Toutes cibles</option>
            <option value="session">session</option>
            <option value="alert">alert</option>
            <option value="api_token">api_token</option>
            <option value="project">project</option>
            <option value="team">team</option>
            <option value="organization">organization</option>
            <option value="user">user</option>
            <option value="scan_run">scan_run</option>
          </select>
          <button
            type="button"
            className="cc-btn"
            onClick={() => void logsQuery.refetch()}
            disabled={logsQuery.isFetching}
          >
            <RefreshCw size={13} /> Actualiser
          </button>
          <button
            type="button"
            className="cc-btn cc-btn-primary"
            data-testid="audit-export-btn"
            onClick={() => void handleExportJson()}
          >
            <Download size={13} /> Exporter JSON
          </button>
        </div>
      </div>

      {exportStatus && (
        <div
          data-testid="audit-export-status"
          style={{ fontSize: 12, color: "var(--text-muted)", marginBottom: 10 }}
        >
          {exportStatus}
        </div>
      )}

      {logsQuery.isLoading ? (
        <div style={{ fontSize: 12.5, color: "var(--text-muted)", padding: 16 }}>Chargement…</div>
      ) : items.length === 0 ? (
        <div style={{ fontSize: 12.5, color: "var(--text-muted)", padding: 16 }}>
          Aucune entrée d&apos;audit pour ces filtres.
        </div>
      ) : (
        <div style={{ overflowX: "auto" }}>
          <table
            data-testid="audit-log-table"
            style={{ width: "100%", borderCollapse: "collapse", fontSize: 12 }}
          >
            <thead>
              <tr style={{ borderBottom: "1px solid var(--border-subtle)", textAlign: "left" }}>
                <th style={{ padding: "7px 8px", color: "var(--text-dim)" }}>Horodatage</th>
                <th style={{ padding: "7px 8px", color: "var(--text-dim)" }}>Acteur</th>
                <th style={{ padding: "7px 8px", color: "var(--text-dim)" }}>Action</th>
                <th style={{ padding: "7px 8px", color: "var(--text-dim)" }}>Cible</th>
                <th style={{ padding: "7px 8px", color: "var(--text-dim)" }}>Métadonnées</th>
              </tr>
            </thead>
            <tbody>
              {items.map((entry) => (
                <tr key={entry.id} style={{ borderBottom: "1px solid var(--border-row)" }}>
                  <td
                    className="font-mono"
                    style={{ padding: "7px 8px", whiteSpace: "nowrap", color: "var(--text-muted)" }}
                  >
                    {formatTimestamp(entry.created_at)}
                  </td>
                  <td style={{ padding: "7px 8px", fontWeight: 500 }}>{entry.actor_label}</td>
                  <td style={{ padding: "7px 8px" }}>
                    <span
                      className="cc-badge font-mono"
                      style={{
                        background: "var(--st-suppressed-bg)",
                        color: "var(--st-suppressed-fg)",
                      }}
                    >
                      {entry.action}
                    </span>
                  </td>
                  <td className="font-mono" style={{ padding: "7px 8px", color: "var(--text-muted)" }}>
                    {entry.target_type}
                    {entry.target_id ? `:${entry.target_id.slice(0, 10)}` : ""}
                  </td>
                  <td
                    className="font-mono"
                    style={{
                      padding: "7px 8px",
                      color: "var(--text-muted)",
                      maxWidth: 360,
                      overflow: "hidden",
                      textOverflow: "ellipsis",
                      whiteSpace: "nowrap",
                    }}
                    title={JSON.stringify(entry.metadata)}
                  >
                    {JSON.stringify(entry.metadata)}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {/* Pagination */}
      {total > PAGE_SIZE && (
        <div
          style={{
            display: "flex",
            justifyContent: "space-between",
            alignItems: "center",
            marginTop: 12,
            fontSize: 12,
            color: "var(--text-muted)",
          }}
        >
          <span>
            Affichage {offset + 1}–{Math.min(offset + items.length, total)} sur {total}
          </span>
          <div style={{ display: "flex", gap: 6 }}>
            <button
              type="button"
              className="cc-btn"
              disabled={offset === 0}
              onClick={() => setOffset(Math.max(0, offset - PAGE_SIZE))}
            >
              Précédent
            </button>
            <button
              type="button"
              className="cc-btn"
              disabled={offset + PAGE_SIZE >= total}
              onClick={() => setOffset(offset + PAGE_SIZE)}
            >
              Suivant
            </button>
          </div>
        </div>
      )}
    </section>
  );
}
