import { useMemo, useRef, type Ref } from "react";
import {
  createColumnHelper,
  flexRender,
  getCoreRowModel,
  useReactTable,
} from "@tanstack/react-table";
import { useVirtualizer } from "@tanstack/react-virtual";

import { gitReferenceLabel, type AlertSummary } from "../types/domain";
import { AlertStatusBadge, PillarBadge, SeverityBadge } from "./Badges";

export interface AlertsTableProps {
  alerts: AlertSummary[];
  selectedAlertId: string | null;
  selectedRowRef: Ref<HTMLDivElement>;
  onSelectAlert: (alertId: string) => void;
  isLoading: boolean;
  showGitRef: boolean;
}

const columnHelper = createColumnHelper<AlertSummary>();

const GRID_TEMPLATE = "82px 72px minmax(190px, 1fr) 128px 132px";
const ROW_HEIGHT = 58;

export function AlertsTable({
  alerts,
  selectedAlertId,
  selectedRowRef,
  onSelectAlert,
  isLoading,
  showGitRef,
}: AlertsTableProps) {
  const scrollContainerRef = useRef<HTMLDivElement>(null);

  const columns = useMemo(
    () => [
      columnHelper.accessor("severity", {
        header: "Sévérité",
        cell: (info) => <SeverityBadge severity={info.getValue()} />,
      }),
      columnHelper.accessor("pillar", {
        header: "Pilier",
        cell: (info) => <PillarBadge pillar={info.getValue()} />,
      }),
      columnHelper.display({
        id: "finding",
        header: "Alert / Règle / Fichier",
        cell: ({ row }) => {
          const a = row.original;
          const loc = a.start_line > 0 ? `${a.file_path}:${a.start_line}` : a.file_path;
          return (
            <div style={{ minWidth: 0 }}>
              <div
                style={{
                  fontWeight: 600,
                  color: "var(--text-strong)",
                  fontSize: 12.5,
                  overflow: "hidden",
                  textOverflow: "ellipsis",
                  whiteSpace: "nowrap",
                }}
                title={a.title}
              >
                {a.title}
              </div>
              <div
                className="font-mono"
                style={{
                  fontSize: 11,
                  color: "var(--text-muted)",
                  marginTop: 2,
                  overflow: "hidden",
                  textOverflow: "ellipsis",
                  whiteSpace: "nowrap",
                }}
                title={`${a.rule_id} · ${loc}`}
              >
                {a.rule_id} · {loc}
              </div>
            </div>
          );
        },
      }),
      columnHelper.display({
        id: "project",
        header: "Projet",
        cell: ({ row }) => {
          const a = row.original;
          const reference = showGitRef && a.git_ref ? gitReferenceLabel(a.git_ref) : null;
          return (
            <div className={reference ? "cc-alert-project cc-alert-project-with-ref" : "cc-alert-project"}>
              <span
                style={{
                  fontSize: 12,
                  color: "var(--text-muted)",
                  overflow: "hidden",
                  textOverflow: "ellipsis",
                  whiteSpace: "nowrap",
                }}
                title={a.project_name}
              >
                {a.project_slug}
              </span>
              {reference && <span className="cc-alert-project-ref" title={reference}>{reference}</span>}
              {a.pr_number ? (
                <span
                  className="cc-badge"
                  style={{
                    fontSize: 10,
                    background: "var(--pil-sca-bg)",
                    color: "var(--pil-sca-fg)",
                    borderColor: "var(--pil-sca-bd)",
                  }}
                >
                  PR #{a.pr_number}
                </span>
              ) : null}
            </div>
          );
        },
      }),
      columnHelper.display({
        id: "status",
        header: "Statut",
        cell: ({ row }) => {
          const a = row.original;
          return (
            <AlertStatusBadge
              bucket={a.bucket}
              pillar={a.pillar}
              triageDecision={a.active_triage?.decision}
            />
          );
        },
      }),
    ],
    [showGitRef],
  );

  const table = useReactTable({
    data: alerts,
    columns,
    getCoreRowModel: getCoreRowModel(),
    getRowId: (row) => row.id,
  });

  const { rows } = table.getRowModel();

  const rowVirtualizer = useVirtualizer({
    count: rows.length,
    getScrollElement: () => scrollContainerRef.current,
    estimateSize: () => ROW_HEIGHT,
    overscan: 12,
  });

  const virtualRows = rowVirtualizer.getVirtualItems();

  return (
    <div
      ref={scrollContainerRef}
      data-testid="alerts-table-scroll"
      style={{
        flex: 1,
        overflowY: "auto",
        overflowX: "auto",
        position: "relative",
      }}
    >
      {/* Sticky header */}
      <div
        role="row"
        style={{
          display: "grid",
          gridTemplateColumns: GRID_TEMPLATE,
          position: "sticky",
          top: 0,
          zIndex: 2,
          background: "var(--bg-table-head)",
          borderBottom: "1px solid var(--border-subtle)",
          padding: "8px 12px",
          gap: 8,
          minWidth: 640,
        }}
      >
        {table.getHeaderGroups().map((headerGroup) =>
          headerGroup.headers.map((header) => (
            <div
              key={header.id}
              role="columnheader"
              style={{
                fontSize: 10.5,
                textTransform: "uppercase",
                letterSpacing: "0.06em",
                color: "var(--text-dim)",
                fontWeight: 700,
              }}
            >
              {flexRender(header.column.columnDef.header, header.getContext())}
            </div>
          )),
        )}
      </div>

      {/* Body */}
      {isLoading ? (
        <div
          style={{
            padding: 36,
            textAlign: "center",
            color: "var(--text-muted)",
            fontSize: 13,
          }}
        >
          Chargement des Alertes…
        </div>
      ) : rows.length === 0 ? (
        <div
          data-testid="alerts-empty-state"
          style={{
            padding: 40,
            textAlign: "center",
            color: "var(--text-muted)",
            fontSize: 13,
          }}
        >
          Aucune Alert pour ces filtres.
        </div>
      ) : (
        <div
          role="rowgroup"
          data-testid="alerts-table-body"
          style={{
            height: `${rowVirtualizer.getTotalSize()}px`,
            position: "relative",
            minWidth: 640,
          }}
        >
          {virtualRows.map((virtualRow) => {
            const row = rows[virtualRow.index];
            const alert = row.original;
            const isSelected = alert.id === selectedAlertId;
            return (
              <div
                key={row.id}
                ref={isSelected ? selectedRowRef : undefined}
                role="row"
                tabIndex={0}
                data-testid={`alert-row-${alert.id}`}
                data-pillar={alert.pillar}
                data-severity={alert.severity}
                data-selected={isSelected ? "true" : "false"}
                onClick={() => onSelectAlert(alert.id)}
                onKeyDown={(e) => {
                  if (e.key === "Enter" || e.key === " ") {
                    e.preventDefault();
                    onSelectAlert(alert.id);
                  }
                }}
                style={{
                  position: "absolute",
                  top: 0,
                  left: 0,
                  width: "100%",
                  height: `${ROW_HEIGHT}px`,
                  transform: `translateY(${virtualRow.start}px)`,
                  display: "grid",
                  gridTemplateColumns: GRID_TEMPLATE,
                  alignItems: "center",
                  gap: 8,
                  padding: "0 12px",
                  cursor: "pointer",
                  borderBottom: "1px solid var(--border-row)",
                  background: isSelected ? "var(--bg-row-selected)" : "transparent",
                  boxShadow: isSelected ? "inset 3px 0 0 var(--accent-border)" : "none",
                }}
              >
                {row.getVisibleCells().map((cell) => (
                  <div key={cell.id} role="cell" style={{ minWidth: 0 }}>
                    {flexRender(cell.column.columnDef.cell, cell.getContext())}
                  </div>
                ))}
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}
