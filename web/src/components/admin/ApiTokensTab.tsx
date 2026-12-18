import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Check, Copy, KeyRound, ShieldOff, X } from "lucide-react";

import { api, ApiClientError } from "../../api/client";
import type { AdminTabProps } from "../../extensions/registry";
import type { CreatedApiTokenResponse } from "../../types/domain";
import { effectiveOrgRole, formatTimestamp, roleSatisfies } from "../../types/domain";

export function ApiTokensTab({ me, organization }: AdminTabProps) {
  const queryClient = useQueryClient();
  const isOrgAdmin = roleSatisfies(effectiveOrgRole(me, organization.id), "admin");

  const [name, setName] = useState("");
  const [scope, setScope] = useState<"organization" | "project">(
    isOrgAdmin ? "organization" : "project",
  );
  const [projectSlug, setProjectSlug] = useState("");
  const [expiresDate, setExpiresDate] = useState("");
  const [formError, setFormError] = useState<string | null>(null);
  const [createdBanner, setCreatedBanner] = useState<CreatedApiTokenResponse | null>(null);
  const [copied, setCopied] = useState(false);

  const tokensQuery = useQuery({
    queryKey: ["api-tokens", organization.slug],
    queryFn: () => api.listApiTokens(organization.slug),
  });

  const projectsQuery = useQuery({
    queryKey: ["projects", organization.slug],
    queryFn: () => api.listProjects(organization.slug),
  });

  const createMutation = useMutation({
    mutationFn: () =>
      api.createApiToken(organization.slug, {
        name: name.trim(),
        project_slug: scope === "project" ? projectSlug : null,
        expires_at: expiresDate ? `${expiresDate}T23:59:59Z` : null,
      }),
    onSuccess: (created) => {
      setCreatedBanner(created);
      setCopied(false);
      setName("");
      setExpiresDate("");
      setFormError(null);
      void queryClient.invalidateQueries({ queryKey: ["api-tokens", organization.slug] });
    },
    onError: (err) => {
      setFormError(
        err instanceof ApiClientError ? err.message : "Erreur lors de la création du jeton.",
      );
    },
  });

  const revokeMutation = useMutation({
    mutationFn: (tokenId: string) => api.revokeApiToken(organization.slug, tokenId),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ["api-tokens", organization.slug] });
    },
  });

  async function copyRawToken() {
    if (!createdBanner) return;
    try {
      await navigator.clipboard.writeText(createdBanner.raw_token);
      setCopied(true);
    } catch {
      setCopied(false);
    }
  }

  const tokens = tokensQuery.data ?? [];
  const projects = projectsQuery.data ?? [];

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 18 }}>
      {/* One-time secret reveal banner */}
      {createdBanner && (
        <section
          data-testid="one-time-token-banner"
          style={{
            background: "rgba(37, 99, 235, 0.14)",
            border: "1px solid var(--accent-border)",
            borderRadius: 8,
            padding: 14,
            display: "flex",
            flexDirection: "column",
            gap: 8,
          }}
        >
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
            <strong style={{ fontSize: 13.5, color: "var(--text-strong)" }}>
              Jeton API créé : {createdBanner.token.name} — affiché 1 seule fois
            </strong>
            <button
              type="button"
              className="cc-btn"
              data-testid="dismiss-token-banner"
              onClick={() => setCreatedBanner(null)}
              style={{ padding: "3px 6px" }}
            >
              <X size={13} /> Fermer
            </button>
          </div>
          <div style={{ fontSize: 12, color: "var(--text-secondary)" }}>
            Copie ce jeton maintenant : seul son hash SHA-256 est stocké côté serveur, il ne pourra
            plus jamais être affiché après fermeture de cette bannière.
          </div>
          <div style={{ display: "flex", gap: 8, alignItems: "center" }}>
            <code
              data-testid="one-time-raw-token"
              className="font-mono"
              style={{
                flex: 1,
                background: "var(--bg-code)",
                color: "#93c5fd",
                padding: "8px 10px",
                borderRadius: 6,
                fontSize: 12,
                wordBreak: "break-all",
              }}
            >
              {createdBanner.raw_token}
            </code>
            <button
              type="button"
              className="cc-btn cc-btn-primary"
              data-testid="copy-raw-token-btn"
              onClick={() => void copyRawToken()}
            >
              {copied ? <Check size={13} /> : <Copy size={13} />}
              {copied ? "Copié" : "Copier"}
            </button>
          </div>
        </section>
      )}

      {/* Create Token Form */}
      <section className="cc-card">
        <h3 style={{ margin: "0 0 10px", fontSize: 14, color: "var(--text-strong)" }}>
          Créer un jeton API d&apos;ingestion CI
        </h3>
        <form
          onSubmit={(e) => {
            e.preventDefault();
            if (scope === "project" && !projectSlug) {
              setFormError("Sélectionne un projet pour un jeton scopé Projet.");
              return;
            }
            createMutation.mutate();
          }}
          style={{
            display: "grid",
            gridTemplateColumns: "1fr 160px 180px 160px auto",
            gap: 8,
            alignItems: "center",
          }}
        >
          <input
            className="cc-input"
            data-testid="token-name-input"
            placeholder="Nom du jeton (ex. jenkins-payments-ci)"
            value={name}
            onChange={(e) => setName(e.target.value)}
            required
          />
          <select
            className="cc-input"
            data-testid="token-scope-select"
            value={scope}
            onChange={(e) => setScope(e.target.value as "organization" | "project")}
          >
            {isOrgAdmin && <option value="organization">Organization</option>}
            <option value="project">Project</option>
          </select>
          <select
            className="cc-input"
            data-testid="token-project-select"
            disabled={scope !== "project"}
            value={projectSlug}
            onChange={(e) => setProjectSlug(e.target.value)}
          >
            <option value="">{scope === "project" ? "Projet cible…" : "Toute l'Org"}</option>
            {projects.map((p) => (
              <option key={p.id} value={p.slug}>
                {p.name} ({p.slug})
              </option>
            ))}
          </select>
          <input
            type="date"
            className="cc-input"
            title="Date d'expiration optionnelle"
            value={expiresDate}
            onChange={(e) => setExpiresDate(e.target.value)}
          />
          <button
            type="submit"
            className="cc-btn cc-btn-primary"
            data-testid="create-token-btn"
            disabled={createMutation.isPending}
          >
            <KeyRound size={13} /> Générer
          </button>
        </form>
        {formError && (
          <div style={{ fontSize: 12, color: "#f87171", marginTop: 8 }}>{formError}</div>
        )}
      </section>

      {/* Token Table */}
      <section className="cc-card" data-testid="tokens-table-card">
        <h3 style={{ margin: "0 0 12px", fontSize: 14, color: "var(--text-strong)" }}>
          Jetons API ({tokens.length})
        </h3>
        {tokens.length === 0 ? (
          <div style={{ fontSize: 12.5, color: "var(--text-muted)" }}>
            Aucun jeton API configuré.
          </div>
        ) : (
          <table style={{ width: "100%", borderCollapse: "collapse", fontSize: 12.5 }}>
            <thead>
              <tr style={{ borderBottom: "1px solid var(--border-subtle)", textAlign: "left" }}>
                <th style={{ padding: "7px 8px", color: "var(--text-dim)" }}>Nom</th>
                <th style={{ padding: "7px 8px", color: "var(--text-dim)" }}>Scope</th>
                <th style={{ padding: "7px 8px", color: "var(--text-dim)" }}>Préfixe</th>
                <th style={{ padding: "7px 8px", color: "var(--text-dim)" }}>Expiration</th>
                <th style={{ padding: "7px 8px", color: "var(--text-dim)" }}>Statut</th>
                <th style={{ padding: "7px 8px", color: "var(--text-dim)" }}>Actions</th>
              </tr>
            </thead>
            <tbody>
              {tokens.map((t) => {
                const isRevoked = Boolean(t.revoked_at);
                return (
                  <tr
                    key={t.id}
                    data-testid={`token-row-${t.token_prefix}`}
                    style={{ borderBottom: "1px solid var(--border-row)" }}
                  >
                    <td style={{ padding: "8px", fontWeight: 600 }}>{t.name}</td>
                    <td style={{ padding: "8px" }}>
                      <span
                        className="cc-badge"
                        style={{
                          background:
                            t.scope === "organization"
                              ? "var(--pil-sast-bg)"
                              : "var(--pil-sca-bg)",
                          color:
                            t.scope === "organization"
                              ? "var(--pil-sast-fg)"
                              : "var(--pil-sca-fg)",
                        }}
                      >
                        {t.scope}
                      </span>
                    </td>
                    <td className="font-mono" style={{ padding: "8px", color: "var(--text-muted)" }}>
                      {t.token_prefix}…
                    </td>
                    <td style={{ padding: "8px", color: "var(--text-muted)" }}>
                      {formatTimestamp(t.expires_at)}
                    </td>
                    <td style={{ padding: "8px" }}>
                      <span
                        className="cc-badge"
                        style={
                          isRevoked
                            ? { background: "var(--st-open-bg)", color: "var(--st-open-fg)" }
                            : {
                                background: "var(--st-mitigated-bg)",
                                color: "var(--st-mitigated-fg)",
                              }
                        }
                      >
                        {isRevoked ? "Révoqué" : "Actif"}
                      </span>
                    </td>
                    <td style={{ padding: "8px" }}>
                      {!isRevoked && (
                        <button
                          type="button"
                          className="cc-btn cc-btn-danger"
                          data-testid={`revoke-token-${t.token_prefix}`}
                          disabled={revokeMutation.isPending}
                          onClick={() => revokeMutation.mutate(t.id)}
                          style={{ padding: "4px 8px", fontSize: 11.5 }}
                        >
                          <ShieldOff size={12} /> Révoquer
                        </button>
                      )}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        )}
      </section>
    </div>
  );
}
