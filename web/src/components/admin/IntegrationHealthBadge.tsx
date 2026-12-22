import {
  AlertTriangle,
  CheckCircle2,
  CircleDashed,
  Clock3,
  Loader2,
  XCircle,
} from "lucide-react";

import type { IntegrationHealthResponse, IntegrationHealthStatus } from "../../types/domain";
import { formatTimestamp } from "../../types/domain";

const STATUS_PRESENTATION: Record<
  IntegrationHealthStatus,
  { label: string; className: string; icon: typeof CheckCircle2 }
> = {
  unknown: {
    label: "En attente",
    className: "cc-conn-badge-untested",
    icon: CircleDashed,
  },
  healthy: {
    label: "Saine",
    className: "cc-conn-badge-ok",
    icon: CheckCircle2,
  },
  degraded: {
    label: "Dégradée",
    className: "cc-conn-badge-warning",
    icon: AlertTriangle,
  },
  failing: {
    label: "En échec",
    className: "cc-conn-badge-error",
    icon: XCircle,
  },
  stale: {
    label: "Périmée",
    className: "cc-conn-badge-warning",
    icon: Clock3,
  },
};

export function IntegrationHealthBadge({
  health,
  loading,
  unavailable,
  testId,
}: {
  health?: IntegrationHealthResponse;
  loading: boolean;
  unavailable: boolean;
  testId?: string;
}) {
  const presentation = health ? STATUS_PRESENTATION[health.status] : STATUS_PRESENTATION.unknown;
  const label = unavailable ? "Indisponible" : loading ? "Chargement…" : presentation.label;
  const className = unavailable ? "cc-conn-badge-error" : presentation.className;
  const Icon = unavailable ? AlertTriangle : loading ? Loader2 : presentation.icon;
  const checkLabel = health?.provider === "webhook" ? "Tentative" : "Contrôle";
  const successLabel = health?.provider === "webhook" ? "Livraison" : "Succès";
  const checkedAt = formatTimestamp(health?.last_checked_at);
  const succeededAt = health?.last_success_at
    ? formatTimestamp(health.last_success_at)
    : "Jamais";
  const details = unavailable
    ? "État de santé indisponible."
    : loading && !health
      ? "Chargement de l’état de santé."
      : health
        ? `${checkLabel} : ${checkedAt} · ${successLabel} : ${succeededAt}`
        : "Aucun contrôle périodique enregistré.";

  return (
    <span
      className="cc-integration-health"
      data-testid={testId}
      aria-label={`Surveillance automatique : ${label}. ${details}`}
      title={details}
    >
      <span className={`cc-conn-badge ${className}`}>
        <Icon size={12} className={loading ? "cc-spin" : undefined} aria-hidden="true" />
        {label}
      </span>
      <small className="cc-integration-health-meta">
        {health && !unavailable ? (
          <>
            <span>
              {checkLabel} : {checkedAt}
            </span>
            <span>
              {successLabel} : {succeededAt}
            </span>
          </>
        ) : (
          <span>{details}</span>
        )}
      </small>
    </span>
  );
}
