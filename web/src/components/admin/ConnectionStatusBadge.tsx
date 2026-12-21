import { CheckCircle2, CircleDashed, Loader2, XCircle } from "lucide-react";

export type ConnectionCheckState =
  | { status: "untested" }
  | { status: "testing" }
  | { status: "ok"; message?: string; latencyMs?: number }
  | { status: "error"; message: string; latencyMs?: number };

export function ConnectionStatusBadge({
  check,
  testId,
}: {
  check: ConnectionCheckState;
  testId?: string;
}) {
  if (check.status === "testing") {
    return (
      <span className="cc-conn-badge cc-conn-badge-testing" data-testid={testId}>
        <Loader2 size={12} className="cc-spin" aria-hidden="true" />
        Test en cours…
      </span>
    );
  }

  if (check.status === "ok") {
    return (
      <span className="cc-conn-badge cc-conn-badge-ok" data-testid={testId}>
        <CheckCircle2 size={12} aria-hidden="true" />
        Connecté
        {check.latencyMs !== undefined && (
          <span className="font-mono">· {check.latencyMs} ms</span>
        )}
      </span>
    );
  }

  if (check.status === "error") {
    return (
      <span className="cc-conn-badge cc-conn-badge-error" data-testid={testId}>
        <XCircle size={12} aria-hidden="true" />
        Échec
        {check.latencyMs !== undefined && (
          <span className="font-mono">· {check.latencyMs} ms</span>
        )}
      </span>
    );
  }

  return (
    <span className="cc-conn-badge cc-conn-badge-untested" data-testid={testId}>
      <CircleDashed size={12} aria-hidden="true" />
      Non testé
    </span>
  );
}

export function ConnectionCheckDetail({
  check,
  testId,
}: {
  check: ConnectionCheckState;
  testId?: string;
}) {
  if (check.status === "ok" && check.message) {
    return (
      <p
        className="cc-conn-detail cc-conn-detail-ok"
        role="status"
        data-testid={testId}
      >
        {check.message}
      </p>
    );
  }

  if (check.status === "error") {
    return (
      <p
        className="cc-conn-detail cc-conn-detail-error"
        role="alert"
        data-testid={testId}
      >
        {check.message}
      </p>
    );
  }

  return null;
}
