import { RefreshCw } from "lucide-react";

import { ApiClientError } from "../../api/client";

const RATE_LIMIT_MESSAGES: Record<string, string> = {
  public_scm_local_pacing:
    "Ephor a temporairement ralenti cette requête pour respecter le quota partagé.",
  public_scm_request_in_progress:
    "Une autre requête vers ce fournisseur est déjà en cours.",
  public_scm_provider_rate_limited:
    "Le fournisseur SCM a réellement limité cette requête.",
  public_scm_git_rate_limited:
    "Le transport Git public a limité la récupération des références.",
};

function retryCountdown(seconds: number): string {
  if (seconds < 60) return `${seconds} s`;
  const minutes = Math.floor(seconds / 60);
  const remainingSeconds = seconds % 60;
  return remainingSeconds === 0
    ? `${minutes} min`
    : `${minutes} min ${remainingSeconds} s`;
}

export function PublicRepositoryImportFeedback({
  error,
  projectsLoading,
  projectsError,
  retryAfterRemaining,
  onRetry,
}: {
  error: unknown;
  projectsLoading: boolean;
  projectsError: boolean;
  retryAfterRemaining: number | null;
  onRetry: () => void;
}) {
  const message =
    error instanceof ApiClientError
      ? RATE_LIMIT_MESSAGES[error.code] ?? error.message
      : error instanceof Error
        ? error.message
      : error
        ? "Impossible de vérifier ou importer le dépôt public."
        : null;

  return (
    <>
      {message && (
        <p
          role="alert"
          data-testid="public-repository-request-error"
          style={{ margin: 0, color: "var(--st-open-fg)", fontSize: 12 }}
        >
          {message}
        </p>
      )}
      {retryAfterRemaining !== null && (
        <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
          <p role="status" style={{ margin: 0, color: "var(--text-muted)", fontSize: 12 }}>
            {retryAfterRemaining > 0
              ? `Nouvelle tentative possible dans ${retryCountdown(retryAfterRemaining)}.`
              : "Le délai d’attente est écoulé."}
          </p>
          <button
            type="button"
            className="cc-btn"
            data-testid="public-scm-retry"
            disabled={retryAfterRemaining > 0}
            onClick={onRetry}
          >
            <RefreshCw size={12} />
            {retryAfterRemaining > 0
              ? `Réessayer dans ${retryCountdown(retryAfterRemaining)}`
              : "Réessayer maintenant"}
          </button>
        </div>
      )}
      {projectsLoading && (
        <p role="status" style={{ margin: 0, color: "var(--text-muted)", fontSize: 12 }}>
          Vérification des projets existants…
        </p>
      )}
      {projectsError && (
        <p role="alert" style={{ margin: 0, color: "var(--st-open-fg)", fontSize: 12 }}>
          Impossible de vérifier l’unicité des slugs de projet.
        </p>
      )}
    </>
  );
}
