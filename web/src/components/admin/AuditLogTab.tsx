import { useEffect, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { Download, RefreshCw } from "lucide-react";

import { api } from "../../api/client";
import type { AdminTabProps } from "../../extensions/registry";
import type { AuditLogEntry } from "../../types/domain";
import { formatTimestamp } from "../../types/domain";

const PAGE_SIZE = 25;

function initialAuditPage(): number {
  const rawPage = Number.parseInt(new URLSearchParams(window.location.search).get("audit_page") ?? "", 10);
  return Number.isFinite(rawPage) && rawPage > 1 ? rawPage : 1;
}

function csvCell(value: string): string {
  const safeValue = /^[=+\-@\t\r]/.test(value) ? `'${value}` : value;
  return `"${safeValue.replace(/"/g, '""')}"`;
}

function auditEntriesToCsv(entries: AuditLogEntry[]): string {
  const rows = [
    [
      "ID",
      "Organisation",
      "Horodatage",
      "ID acteur",
      "Acteur",
      "Action",
      "Type de cible",
      "ID cible",
      "Métadonnées",
    ],
    ...entries.map((entry) => [
      entry.id,
      entry.organization_id,
      entry.created_at,
      entry.actor_user_id ?? "",
      entry.actor_label,
      entry.action,
      entry.target_type,
      entry.target_id ?? "",
      JSON.stringify(entry.metadata) ?? "",
    ]),
  ];
  return `\uFEFF${rows.map((row) => row.map(csvCell).join(",")).join("\r\n")}`;
}

export function AuditLogTab({ organization }: AdminTabProps) {
  const initialParams = new URLSearchParams(window.location.search);
  const [actionFilter, setActionFilter] = useState(initialParams.get("audit_action") ?? "");
  const [targetTypeFilter, setTargetTypeFilter] = useState(initialParams.get("audit_target") ?? "");
  const [offset, setOffset] = useState((initialAuditPage() - 1) * PAGE_SIZE);
  const [exportFormat, setExportFormat] = useState<"json" | "csv">("json");
  const [exportStatus, setExportStatus] = useState<string | null>(null);

  function writeAuditUrl(action: string, targetType: string, nextOffset: number, push: boolean) {
    const url = new URL(window.location.href);
    url.searchParams.set("org", organization.slug);
    if (action.trim()) url.searchParams.set("audit_action", action.trim());
    else url.searchParams.delete("audit_action");
    if (targetType) url.searchParams.set("audit_target", targetType);
    else url.searchParams.delete("audit_target");

    const pageNumber = Math.floor(nextOffset / PAGE_SIZE) + 1;
    if (pageNumber > 1) url.searchParams.set("audit_page", String(pageNumber));
    else url.searchParams.delete("audit_page");

    const nextUrl = `${url.pathname}${url.search}${url.hash}`;
    if (push) window.history.pushState(window.history.state, "", nextUrl);
    else window.history.replaceState(window.history.state, "", nextUrl);
  }

  useEffect(() => {
    function syncFromUrl() {
      const params = new URLSearchParams(window.location.search);
      const pageNumber = Number.parseInt(params.get("audit_page") ?? "", 10);
      setActionFilter(params.get("audit_action") ?? "");
      setTargetTypeFilter(params.get("audit_target") ?? "");
      setOffset(Number.isFinite(pageNumber) && pageNumber > 1 ? (pageNumber - 1) * PAGE_SIZE : 0);
    }

    window.addEventListener("popstate", syncFromUrl);
    return () => window.removeEventListener("popstate", syncFromUrl);
  }, []);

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

  async function handleDownload() {
    setExportStatus("Export…");
    try {
      const entries = await api.exportAuditLogs(organization.slug, {
        action: actionFilter.trim() || undefined,
        target_type: targetTypeFilter || undefined,
      });
      const isCsv = exportFormat === "csv";
      const blob = new Blob(
        [isCsv ? auditEntriesToCsv(entries) : JSON.stringify(entries, null, 2)],
        { type: isCsv ? "text/csv;charset=utf-8" : "application/json" },
      );
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `ephor-audit-logs-${organization.slug}.${exportFormat}`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
      setExportStatus(`${entries.length} événement(s) téléchargé(s) en ${exportFormat.toUpperCase()}.`);
    } catch {
      setExportStatus("Échec du téléchargement.");
    }
  }

  const page = logsQuery.data;
  const items = page?.items ?? [];
  const total = page?.total ?? 0;
  const currentPage = Math.floor(offset / PAGE_SIZE) + 1;
  const pageCount = Math.max(1, Math.ceil(total / PAGE_SIZE));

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
            Connexions, RBAC, jetons API, projets et décisions de triage — téléchargement JSON ou CSV.
          </div>
        </div>
        <div style={{ display: "flex", gap: 8, alignItems: "center", flexWrap: "wrap" }}>
          <input
            className="cc-input font-mono"
            data-testid="audit-action-filter"
            placeholder="Action exacte (ex. api_token.created)"
            value={actionFilter}
            onChange={(e) => {
              const nextAction = e.target.value;
              setActionFilter(nextAction);
              setOffset(0);
              writeAuditUrl(nextAction, targetTypeFilter, 0, false);
            }}
            style={{ width: 220 }}
          />
          <select
            className="cc-input"
            data-testid="audit-target-filter"
            value={targetTypeFilter}
            onChange={(e) => {
              const nextTarget = e.target.value;
              setTargetTypeFilter(nextTarget);
              setOffset(0);
              writeAuditUrl(actionFilter, nextTarget, 0, false);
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
          <select
            className="cc-input"
            data-testid="audit-export-format"
            aria-label="Format du téléchargement"
            value={exportFormat}
            onChange={(event) => setExportFormat(event.target.value as "json" | "csv")}
          >
            <option value="json">JSON</option>
            <option value="csv">CSV</option>
          </select>
          <button
            type="button"
            className="cc-btn cc-btn-primary"
            data-testid="audit-export-btn"
            onClick={() => void handleDownload()}
          >
            <Download size={13} /> Télécharger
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
            Page {currentPage} sur {pageCount} · Affichage {offset + 1}–
            {Math.min(offset + items.length, total)} sur {total}
          </span>
          <div style={{ display: "flex", gap: 6 }}>
            <button
              type="button"
              className="cc-btn"
              data-testid="audit-prev-page"
              disabled={offset === 0}
              onClick={() => {
                const nextOffset = Math.max(0, offset - PAGE_SIZE);
                setOffset(nextOffset);
                writeAuditUrl(actionFilter, targetTypeFilter, nextOffset, true);
              }}
            >
              Précédent
            </button>
            <button
              type="button"
              className="cc-btn"
              data-testid="audit-next-page"
              disabled={offset + PAGE_SIZE >= total}
              onClick={() => {
                const nextOffset = offset + PAGE_SIZE;
                setOffset(nextOffset);
                writeAuditUrl(actionFilter, targetTypeFilter, nextOffset, true);
              }}
            >
              Suivant
            </button>
          </div>
        </div>
      )}
    </section>
  );
}
