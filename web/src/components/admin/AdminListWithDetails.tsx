import { useEffect, useState } from "react";
import type { ReactNode } from "react";

import type { IntegrationHealthResponse } from "../../types/domain";
import { formatTimestamp } from "../../types/domain";

export type AdminListStatusTone = "good" | "warning" | "error" | "muted" | "unknown";

export interface AdminListItem {
  id: string;
  testId?: string;
  selectorTestId?: string;
  selectorStatusTestId?: string;
  name: string;
  kind: string;
  subtitle: string;
  summary: string;
  statusLabel: string;
  statusTone: AdminListStatusTone;
  statusContent?: ReactNode;
  badges?: ReactNode;
  details: Array<{ label: string; value: string }>;
}

export function integrationStatus(
  health: IntegrationHealthResponse | undefined,
  options: { enabled?: boolean; loading?: boolean; unavailable?: boolean } = {},
): { label: string; tone: AdminListStatusTone } {
  if (options.enabled === false) return { label: "Désactivée", tone: "muted" };
  if (options.unavailable) return { label: "Indisponible", tone: "error" };
  if (options.loading && !health) return { label: "Vérification…", tone: "unknown" };
  if (!health) return { label: "En attente", tone: "unknown" };

  switch (health.status) {
    case "healthy":
      return { label: "Saine", tone: "good" };
    case "degraded":
      return { label: "Dégradée", tone: "warning" };
    case "failing":
      return { label: "En échec", tone: "error" };
    case "stale":
      return { label: "Périmée", tone: "warning" };
    case "unknown":
      return { label: "En attente", tone: "unknown" };
  }
  return { label: "En attente", tone: "unknown" };
}

export function integrationHealthDetails(
  health: IntegrationHealthResponse | undefined,
): Array<{ label: string; value: string }> {
  if (!health) return [{ label: "Surveillance", value: "Aucun contrôle enregistré" }];
  return [
    { label: "Dernier contrôle", value: formatTimestamp(health.last_checked_at) },
    {
      label: "Dernier succès",
      value: health.last_success_at ? formatTimestamp(health.last_success_at) : "Jamais",
    },
    { label: "Échecs consécutifs", value: String(health.consecutive_failures) },
  ];
}

const TONE_STYLES: Record<AdminListStatusTone, { background: string; color: string }> = {
  good: { background: "var(--st-mitigated-bg)", color: "var(--st-mitigated-fg)" },
  warning: { background: "var(--sev-medium-bg)", color: "var(--sev-medium-fg)" },
  error: { background: "var(--st-open-bg)", color: "var(--st-open-fg)" },
  muted: { background: "var(--bg-elevated)", color: "var(--text-muted)" },
  unknown: { background: "var(--bg-elevated)", color: "var(--text-secondary)" },
};

function StatusPill({ item, testId }: { item: AdminListItem; testId?: string }) {
  return (
    <span
      className="cc-chip"
      data-testid={testId}
      style={{ ...TONE_STYLES[item.statusTone], whiteSpace: "nowrap" }}
    >
      {item.statusLabel}
    </span>
  );
}

function ItemDetails({ item }: { item: AdminListItem }) {
  return (
    <dl
      style={{
        display: "grid",
        gridTemplateColumns: "minmax(100px, 0.6fr) minmax(0, 1.4fr)",
        gap: "6px 10px",
        margin: 0,
      }}
    >
      {item.details.map((detail) => (
        <div key={detail.label} style={{ display: "contents" }}>
          <dt style={{ color: "var(--text-muted)", fontSize: 10.5 }}>{detail.label}</dt>
          <dd
            style={{
              margin: 0,
              overflowWrap: "anywhere",
              color: "var(--text-secondary)",
              fontSize: 10.5,
            }}
          >
            {detail.value}
          </dd>
        </div>
      ))}
    </dl>
  );
}

function ItemActions({
  item,
  renderActions,
}: {
  item: AdminListItem;
  renderActions?: (item: AdminListItem) => ReactNode;
}) {
  const actions = renderActions?.(item);
  if (!actions) return null;
  return (
    <div
      className="cc-admin-section-actions"
      style={{ borderTop: "1px solid var(--border-subtle)", paddingTop: 8 }}
    >
      {actions}
    </div>
  );
}

export function AdminListWithDetails({
  items,
  emptyMessage,
  listLabel = "Éléments configurés",
  renderActions,
}: {
  items: AdminListItem[];
  emptyMessage: ReactNode;
  listLabel?: string;
  renderActions?: (item: AdminListItem) => ReactNode;
}) {
  const [selectedId, setSelectedId] = useState(items[0]?.id ?? null);
  useEffect(() => {
    if (!items.some((item) => item.id === selectedId)) {
      setSelectedId(items[0]?.id ?? null);
    }
  }, [items, selectedId]);
  const selected = items.find((item) => item.id === selectedId) ?? null;

  return (
    <div
      data-testid="admin-list-with-details"
      style={{ display: "flex", flexWrap: "wrap", alignItems: "stretch", gap: 10 }}
    >
      {items.length === 0 ? (
        <div
          role="status"
          style={{
            width: "100%",
            padding: 12,
            borderRadius: 8,
            background: "var(--bg-surface)",
            color: "var(--text-muted)",
            fontSize: 12.5,
          }}
        >
          <div className="cc-admin-empty-state">{emptyMessage}</div>
        </div>
      ) : (
        <>
          <nav
            aria-label={listLabel}
            className="cc-card"
            style={{
              display: "flex",
              flex: "1 1 210px",
              flexDirection: "column",
              gap: 5,
              minWidth: 0,
              padding: 8,
            }}
          >
            {items.map((item) => (
              <button
                key={item.id}
                type="button"
                data-testid={item.selectorTestId ?? `admin-list-select-${item.id}`}
                aria-pressed={selectedId === item.id}
                onClick={() => setSelectedId(item.id)}
                style={{
                  display: "flex",
                  alignItems: "center",
                  justifyContent: "space-between",
                  gap: 8,
                  width: "100%",
                  minWidth: 0,
                  padding: 8,
                  border:
                    selectedId === item.id
                      ? "1px solid var(--accent-border)"
                      : "1px solid transparent",
                  borderRadius: 6,
                  background: selectedId === item.id ? "var(--bg-elevated)" : "transparent",
                  color: "var(--text-strong)",
                  textAlign: "left",
                  cursor: "pointer",
                }}
              >
                <span style={{ minWidth: 0 }}>
                  <span
                    style={{
                      display: "block",
                      overflow: "hidden",
                      fontSize: 11.5,
                      textOverflow: "ellipsis",
                      whiteSpace: "nowrap",
                    }}
                  >
                    {item.name}
                  </span>
                  <span
                    style={{
                      display: "block",
                      marginTop: 2,
                      color: "var(--text-muted)",
                      fontSize: 10,
                    }}
                  >
                    {item.kind}
                  </span>
                </span>
                <StatusPill item={item} testId={item.selectorStatusTestId} />
              </button>
            ))}
          </nav>
          {selected && (
            <section
              className="cc-card"
              aria-live="polite"
              aria-label={`Détails de ${selected.name}`}
              data-testid={selected.testId}
              style={{
                display: "flex",
                flex: "2 1 280px",
                flexDirection: "column",
                gap: 10,
                minWidth: 0,
                padding: 12,
              }}
            >
              <div
                style={{
                  display: "flex",
                  justifyContent: "space-between",
                  alignItems: "flex-start",
                  flexWrap: "wrap",
                  gap: 8,
                }}
              >
                <div style={{ minWidth: 0 }}>
                  <div style={{ color: "var(--text-muted)", fontSize: 10.5 }}>{selected.kind}</div>
                  <h4 style={{ margin: "3px 0 0", color: "var(--text-strong)", fontSize: 14 }}>
                    {selected.name}
                  </h4>
                </div>
                {selected.statusContent ?? <StatusPill item={selected} />}
              </div>
              <div
                className="font-mono"
                style={{ overflowWrap: "anywhere", color: "var(--text-muted)", fontSize: 10.5 }}
              >
                {selected.subtitle}
              </div>
              <p style={{ margin: 0, color: "var(--text-secondary)", fontSize: 12 }}>
                {selected.summary}
              </p>
              {selected.badges && (
                <div style={{ display: "flex", flexWrap: "wrap", gap: 6 }}>
                  {selected.badges}
                </div>
              )}
              {selected.details.length > 0 && <ItemDetails item={selected} />}
              <ItemActions item={selected} renderActions={renderActions} />
            </section>
          )}
        </>
      )}
    </div>
  );
}
