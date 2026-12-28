import { useId } from "react";
import { Clock3, Gauge, KeyRound } from "lucide-react";

import type {
  PublicScmProvider,
  PublicScmSettingsResponse,
} from "../../types/domain";

function formatTime(value: string | null | undefined): string | null {
  if (!value) return null;
  const timestamp = Date.parse(value);
  return Number.isNaN(timestamp)
    ? null
    : new Date(timestamp).toLocaleTimeString(undefined, {
        hour: "2-digit",
        minute: "2-digit",
        second: "2-digit",
      });
}

function isFuture(value: string | null | undefined): boolean {
  return Boolean(value && Date.parse(value) > Date.now());
}

export function PublicScmQuotaCard({
  provider,
  settings,
  isLoading,
  isError,
}: {
  provider: PublicScmProvider;
  settings: PublicScmSettingsResponse | undefined;
  isLoading: boolean;
  isError: boolean;
}) {
  const titleId = useId();
  const providerName = provider === "github" ? "GitHub" : "GitLab";
  const quotas = settings?.rate_limits ?? [];
  const apiQuota = quotas.find(
    (quota) => quota.provider === provider && quota.channel === "api",
  );
  const gitQuota = quotas.find(
    (quota) => quota.provider === provider && quota.channel === "git",
  );
  const apiBudget =
    apiQuota?.remaining != null && apiQuota.limit != null
      ? `${apiQuota.remaining} / ${apiQuota.limit} restantes`
      : "Quota pas encore observé";

  return (
    <section
      className="cc-card"
      aria-labelledby={titleId}
      data-testid={`public-scm-quota-card-${provider}`}
    >
      <div
        style={{
          display: "flex",
          alignItems: "flex-start",
          justifyContent: "space-between",
          gap: 12,
          flexWrap: "wrap",
        }}
      >
        <div style={{ display: "flex", alignItems: "flex-start", gap: 9 }}>
          <Gauge size={16} aria-hidden="true" />
          <div>
            <h2 id={titleId} style={{ margin: 0, fontSize: 14, color: "var(--text-strong)" }}>
              Quota et cadence {providerName}
            </h2>
            <p style={{ margin: "5px 0 0", color: "var(--text-muted)", fontSize: 12 }}>
              Les quotas sont partagés par l’instance Ephor et actualisés après les appels au
              fournisseur.
            </p>
          </div>
        </div>
        {settings && (
          <span className="cc-chip" data-testid={`public-scm-quota-mode-${provider}`}>
            {apiQuota?.is_authenticated ? "API avec jeton" : "API anonyme"}
          </span>
        )}
      </div>

      {isLoading && (
        <p role="status" style={{ margin: "12px 0 0", color: "var(--text-muted)", fontSize: 12 }}>
          Chargement de l’état du quota…
        </p>
      )}
      {isError && (
        <p role="alert" style={{ margin: "12px 0 0", color: "var(--st-open-fg)", fontSize: 12 }}>
          Impossible de lire l’état du quota {providerName}.
        </p>
      )}
      {settings && (
        <>
          <div
            style={{
              display: "grid",
              gridTemplateColumns: "repeat(auto-fit, minmax(min(100%, 220px), 1fr))",
              gap: 12,
              marginTop: 14,
            }}
          >
            <div
              style={{
                display: "flex",
                flexDirection: "column",
                gap: 6,
                border: "1px solid var(--border-subtle)",
                padding: 12,
              }}
            >
              <strong style={{ fontSize: 12, color: "var(--text-strong)" }}>
                API {providerName}
              </strong>
              <span
                data-testid={`public-scm-api-quota-${provider}`}
                style={{ fontSize: 13, color: "var(--text-strong)" }}
              >
                {apiBudget}
              </span>
              {apiQuota?.reset_at && (
                <span style={{ fontSize: 11, color: "var(--text-muted)" }}>
                  Réinitialisation fournisseur : {formatTime(apiQuota.reset_at) ?? "inconnue"}
                </span>
              )}
              {isFuture(apiQuota?.cooldown_until) && (
                <span role="status" style={{ fontSize: 11, color: "var(--st-open-fg)" }}>
                  Quota fournisseur suspendu jusqu’à{" "}
                  {formatTime(apiQuota?.cooldown_until) ?? "l’heure indiquée"}.
                </span>
              )}
              {isFuture(apiQuota?.next_request_at) && (
                <span role="status" style={{ fontSize: 11, color: "var(--text-muted)" }}>
                  Prochain créneau local : {formatTime(apiQuota?.next_request_at) ?? "bientôt"}.
                </span>
              )}
            </div>

            <div
              style={{
                display: "flex",
                flexDirection: "column",
                gap: 6,
                border: "1px solid var(--border-subtle)",
                padding: 12,
              }}
            >
              <strong style={{ fontSize: 12, color: "var(--text-strong)" }}>
                Git Smart HTTP
              </strong>
              <span style={{ fontSize: 13, color: "var(--text-strong)" }}>
                Accès anonyme, quota distinct de l’API
              </span>
              {isFuture(gitQuota?.cooldown_until) && (
                <span role="status" style={{ fontSize: 11, color: "var(--st-open-fg)" }}>
                  Transport Git suspendu jusqu’à{" "}
                  {formatTime(gitQuota?.cooldown_until) ?? "l’heure indiquée"}.
                </span>
              )}
              {isFuture(gitQuota?.next_request_at) && (
                <span role="status" style={{ fontSize: 11, color: "var(--text-muted)" }}>
                  Prochain créneau local : {formatTime(gitQuota?.next_request_at) ?? "bientôt"}.
                </span>
              )}
            </div>
          </div>
          {!apiQuota?.is_authenticated && (
            <p
              style={{
                display: "flex",
                alignItems: "flex-start",
                gap: 6,
                margin: "10px 0 0",
                color: "var(--text-muted)",
                fontSize: 12,
              }}
            >
              <KeyRound size={13} aria-hidden="true" />
              Un token de lecture {providerName} reste facultatif : il augmente le budget API.
              Les fetch Git restent anonymes.
            </p>
          )}
          {apiQuota?.remaining === 0 && (
            <p
              role="alert"
              style={{
                display: "flex",
                alignItems: "center",
                gap: 6,
                margin: "10px 0 0",
                color: "var(--st-open-fg)",
                fontSize: 12,
              }}
            >
              <Clock3 size={13} aria-hidden="true" />
              Le budget API observé est épuisé
              {apiQuota.reset_at
                ? ` jusqu’au reset de ${formatTime(apiQuota.reset_at) ?? "l’heure indiquée"}.`
                : "; l’heure de réinitialisation n’a pas été fournie."}
            </p>
          )}
        </>
      )}
    </section>
  );
}
