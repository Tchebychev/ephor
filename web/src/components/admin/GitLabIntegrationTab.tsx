import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  CheckCircle2,
  Download,
  GitBranch,
  Pencil,
  Plus,
  RefreshCw,
  Search,
  ShieldCheck,
  Trash2,
} from "lucide-react";

import { api, ApiClientError } from "../../api/client";
import type { AdminTabProps } from "../../extensions/registry";
import type {
  CreateGitLabConnectionRequest,
  GitLabAuthKind,
  GitLabBrowseProject,
  GitLabConnectionResponse,
  UpdateGitLabConnectionRequest,
} from "../../types/domain";
import { effectiveOrgRole, roleSatisfies } from "../../types/domain";

const AUTH_KIND_LABELS: Record<GitLabAuthKind, string> = {
  service_account: "Service Account (Free+)",
  project_token: "Project Access Token (PrAT)",
  group_token: "Group Access Token (GrAT)",
};

function parseCsvIntegers(raw: string): number[] | null {
  const trimmed = raw.trim();
  if (!trimmed) return [];
  const out: number[] = [];
  for (const part of trimmed.split(",")) {
    const token = part.trim();
    if (!token) continue;
    const parsed = Number.parseInt(token, 10);
    if (!Number.isSafeInteger(parsed) || parsed <= 0) {
      return null;
    }
    out.push(parsed);
  }
  return out;
}

export function GitLabIntegrationTab({ me, organization }: AdminTabProps) {
  const queryClient = useQueryClient();
  const isAdmin = roleSatisfies(effectiveOrgRole(me, organization.id), "admin");

  // Connection create / edit state (Admin)
  const [editingId, setEditingId] = useState<string | null>(null);
  const [displayName, setDisplayName] = useState("");
  const [baseUrl, setBaseUrl] = useState("https://gitlab.com");
  const [authKind, setAuthKind] = useState<GitLabAuthKind>("service_account");
  const [accessToken, setAccessToken] = useState("");
  const [webhookSecret, setWebhookSecret] = useState("");
  const [oidcIssuerUrl, setOidcIssuerUrl] = useState("");
  const [oidcAudience, setOidcAudience] = useState(() => window.location.origin);
  const [extraCaPem, setExtraCaPem] = useState("");
  const [pinnedJwksText, setPinnedJwksText] = useState("");
  const [autoProvision, setAutoProvision] = useState(false);
  const [allowedNamespacesCsv, setAllowedNamespacesCsv] = useState("");
  const [mrNoteDefault, setMrNoteDefault] = useState(true);
  const [connFeedback, setConnFeedback] = useState<{ kind: "ok" | "err"; text: string } | null>(
    null,
  );

  // Guided Project Import state (Admin & SecurityLead)
  const [selectedConnId, setSelectedConnId] = useState<string | null>(null);
  const [searchInput, setSearchInput] = useState("");
  const [submittedSearch, setSubmittedSearch] = useState("");
  const [selectedIds, setSelectedIds] = useState<Record<number, boolean>>({});
  const [importRequireProtected, setImportRequireProtected] = useState(false);
  const [importMrNoteMode, setImportMrNoteMode] = useState<"inherit" | "enabled" | "disabled">(
    "inherit",
  );
  const [importAllowedSourcesCsv, setImportAllowedSourcesCsv] = useState("");
  const [importSubpath, setImportSubpath] = useState("");
  const [importFeedback, setImportFeedback] = useState<{ kind: "ok" | "err"; text: string } | null>(
    null,
  );

  const connectionsQuery = useQuery({
    queryKey: ["gitlab-connections", organization.slug],
    queryFn: () => api.listGitLabConnections(organization.slug),
  });

  const connections = connectionsQuery.data ?? [];
  const activeConnId =
    selectedConnId && connections.some((c) => c.id === selectedConnId)
      ? selectedConnId
      : (connections[0]?.id ?? null);

  const remoteProjectsQuery = useQuery({
    queryKey: ["gitlab-remote-projects", organization.slug, activeConnId, submittedSearch],
    queryFn: () =>
      api.browseGitLabProjects(organization.slug, activeConnId!, {
        search: submittedSearch || undefined,
      }),
    enabled: Boolean(activeConnId),
    retry: false,
  });

  function resetForm() {
    setEditingId(null);
    setDisplayName("");
    setBaseUrl("https://gitlab.com");
    setAuthKind("service_account");
    setAccessToken("");
    setWebhookSecret("");
    setOidcIssuerUrl("");
    setOidcAudience(window.location.origin);
    setExtraCaPem("");
    setPinnedJwksText("");
    setAutoProvision(false);
    setAllowedNamespacesCsv("");
    setMrNoteDefault(true);
  }

  function startEdit(conn: GitLabConnectionResponse) {
    setEditingId(conn.id);
    setDisplayName(conn.display_name);
    setBaseUrl(conn.base_url);
    setAuthKind(conn.auth_kind);
    setAccessToken("");
    setWebhookSecret("");
    setOidcIssuerUrl(conn.oidc_issuer_url);
    setOidcAudience(conn.oidc_audience);
    setExtraCaPem("");
    setPinnedJwksText("");
    setAutoProvision(conn.auto_provision_enabled);
    setAllowedNamespacesCsv(conn.allowed_namespace_ids.join(", "));
    setMrNoteDefault(conn.mr_note_enabled_default);
    setConnFeedback(null);
  }

  const saveConnectionMutation = useMutation({
    mutationFn: async () => {
      const allowedNs = parseCsvIntegers(allowedNamespacesCsv);
      if (allowedNs === null) {
        throw new Error("Les Namespace IDs autorisés doivent être des entiers positifs séparés par des virgules.");
      }

      let pinnedJwks: unknown = undefined;
      if (pinnedJwksText.trim()) {
        try {
          pinnedJwks = JSON.parse(pinnedJwksText);
        } catch {
          throw new Error("Le champ Pinned JWKS doit contenir un objet JSON valide.");
        }
      }

      if (editingId) {
        const updatePayload: UpdateGitLabConnectionRequest = {
          display_name: displayName.trim(),
          base_url: baseUrl.trim(),
          auth_kind: authKind,
          oidc_issuer_url: oidcIssuerUrl.trim() || undefined,
          oidc_audience: oidcAudience.trim() || undefined,
          auto_provision_enabled: autoProvision,
          allowed_namespace_ids: allowedNs,
          mr_note_enabled_default: mrNoteDefault,
        };
        if (accessToken.trim()) updatePayload.access_token = accessToken.trim();
        if (webhookSecret.trim()) updatePayload.webhook_secret = webhookSecret.trim();
        if (extraCaPem.trim()) updatePayload.extra_ca_pem = extraCaPem.trim();
        if (pinnedJwks !== undefined) updatePayload.pinned_jwks_json = pinnedJwks;
        return api.updateGitLabConnection(organization.slug, editingId, updatePayload);
      }

      const createPayload: CreateGitLabConnectionRequest = {
        display_name: displayName.trim(),
        base_url: baseUrl.trim() || "https://gitlab.com",
        auth_kind: authKind,
        access_token: accessToken.trim(),
        webhook_secret: webhookSecret.trim() || null,
        extra_ca_pem: extraCaPem.trim() || null,
        oidc_issuer_url: oidcIssuerUrl.trim() || null,
        oidc_audience: oidcAudience.trim() || null,
        pinned_jwks_json: pinnedJwks,
        auto_provision_enabled: autoProvision,
        allowed_namespace_ids: allowedNs,
        mr_note_enabled_default: mrNoteDefault,
      };
      return api.createGitLabConnection(organization.slug, createPayload);
    },
    onSuccess: (saved) => {
      const wasEdit = Boolean(editingId);
      resetForm();
      setSelectedConnId(saved.id);
      setConnFeedback({
        kind: "ok",
        text: wasEdit
          ? `Connexion « ${saved.display_name} » mise à jour.`
          : `Connexion « ${saved.display_name} » créée et chiffrée (AEAD).`,
      });
      void queryClient.invalidateQueries({ queryKey: ["gitlab-connections", organization.slug] });
    },
    onError: (err) => {
      const msg =
        err instanceof ApiClientError || err instanceof Error
          ? err.message
          : "Erreur lors de l'enregistrement de la connexion GitLab.";
      setConnFeedback({ kind: "err", text: msg });
    },
  });

  const deleteConnectionMutation = useMutation({
    mutationFn: (id: string) => api.deleteGitLabConnection(organization.slug, id),
    onSuccess: (_data, id) => {
      if (editingId === id) resetForm();
      if (selectedConnId === id) setSelectedConnId(null);
      setConnFeedback({ kind: "ok", text: "Connexion GitLab et secrets associés supprimés." });
      void queryClient.invalidateQueries({ queryKey: ["gitlab-connections", organization.slug] });
    },
    onError: (err) => {
      setConnFeedback({
        kind: "err",
        text: err instanceof ApiClientError ? err.message : "Suppression impossible.",
      });
    },
  });

  const importMutation = useMutation({
    mutationFn: async (chosenIds: number[]) => {
      if (!activeConnId) throw new Error("Aucune connexion GitLab sélectionnée.");
      const allowedSources = parseCsvIntegers(importAllowedSourcesCsv);
      if (allowedSources === null) {
        throw new Error(
          "allowed_source_project_ids doit contenir des IDs numériques positifs séparés par des virgules.",
        );
      }
      const mrNoteOverride =
        importMrNoteMode === "inherit" ? null : importMrNoteMode === "enabled";

      return api.importGitLabProjects(organization.slug, activeConnId, {
        projects: chosenIds.map((id) => ({
          gitlab_project_id: id,
          subpath: importSubpath.trim() || null,
          mr_note_enabled: mrNoteOverride,
          require_protected_ref: importRequireProtected,
          allowed_source_project_ids: allowedSources,
        })),
      });
    },
    onSuccess: (res) => {
      setSelectedIds({});
      setImportFeedback({
        kind: "ok",
        text: `${res.imported.length} projet(s) GitLab importé(s) avec liaison project_id immuable.`,
      });
      void queryClient.invalidateQueries({ queryKey: ["projects", organization.slug] });
      void queryClient.invalidateQueries({ queryKey: ["gitlab-connections", organization.slug] });
      void queryClient.invalidateQueries({
        queryKey: ["gitlab-remote-projects", organization.slug, activeConnId],
      });
    },
    onError: (err) => {
      setImportFeedback({
        kind: "err",
        text:
          err instanceof ApiClientError || err instanceof Error
            ? err.message
            : "Échec de l'import GitLab.",
      });
    },
  });

  const remoteProjects: GitLabBrowseProject[] = remoteProjectsQuery.data ?? [];
  const chosenProjectIds = Object.entries(selectedIds)
    .filter(([, checked]) => checked)
    .map(([id]) => Number.parseInt(id, 10));

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 18 }} data-testid="gitlab-admin-tab">
      <section className="cc-card">
        <div
          style={{
            display: "flex",
            alignItems: "center",
            justifyContent: "space-between",
            gap: 12,
            marginBottom: 12,
          }}
        >
          <div>
            <h3
              style={{
                margin: 0,
                fontSize: 14,
                color: "var(--text-strong)",
                display: "flex",
                alignItems: "center",
                gap: 6,
              }}
            >
              <GitBranch size={15} /> Connexions GitLab &amp; Self-Managed CE/EE ({connections.length})
            </h3>
            <div style={{ fontSize: 11.5, color: "var(--text-muted)", marginTop: 2 }}>
              100 % compatible dès GitLab Free / CE (Service Accounts, PrAT/GrAT, CI OIDC &amp;
              Commit Status + MR Note sanitizée).
            </div>
          </div>
        </div>

        {connections.length === 0 ? (
          <div style={{ fontSize: 12.5, color: "var(--text-muted)" }}>
            Aucune connexion GitLab configurée pour cette Organization.
          </div>
        ) : (
          <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
            {connections.map((conn) => {
              const isSelected = conn.id === activeConnId;
              return (
                <div
                  key={conn.id}
                  data-testid={`gitlab-conn-${conn.id}`}
                  style={{
                    border: `1px solid ${isSelected ? "var(--accent)" : "var(--border-subtle)"}`,
                    borderRadius: 8,
                    padding: "10px 12px",
                    background: "var(--bg-surface)",
                    display: "flex",
                    justifyContent: "space-between",
                    alignItems: "flex-start",
                    gap: 12,
                    flexWrap: "wrap",
                  }}
                >
                  <div style={{ display: "flex", flexDirection: "column", gap: 4, minWidth: 260 }}>
                    <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
                      <strong style={{ fontSize: 13.5, color: "var(--text-strong)" }}>
                        {conn.display_name}
                      </strong>
                      <span className="cc-chip" style={{ fontSize: 11 }}>
                        {AUTH_KIND_LABELS[conn.auth_kind]}
                      </span>
                      <span className="cc-chip" style={{ fontSize: 11 }}>
                        {conn.linked_projects_count} projet(s) lié(s)
                      </span>
                    </div>
                    <div className="font-mono" style={{ fontSize: 11.5, color: "var(--text-muted)" }}>
                      URL: {conn.base_url} | OIDC iss: {conn.oidc_issuer_url} | aud:{" "}
                      {conn.oidc_audience}
                    </div>
                    <div className="font-mono" style={{ fontSize: 11, color: "var(--text-dim)" }}>
                      Webhook: POST {window.location.origin}
                      {conn.webhook_path}
                    </div>
                    <div style={{ display: "flex", gap: 6, flexWrap: "wrap", marginTop: 2 }}>
                      {conn.has_webhook_secret && (
                        <span className="cc-chip" style={{ fontSize: 10.5 }}>
                          Webhook HMAC/Token actif
                        </span>
                      )}
                      {conn.has_extra_ca_pem && (
                        <span className="cc-chip" style={{ fontSize: 10.5 }}>
                          CA TLS privée
                        </span>
                      )}
                      {conn.has_pinned_jwks && (
                        <span className="cc-chip" style={{ fontSize: 10.5 }}>
                          JWKS hors-ligne épinglé
                        </span>
                      )}
                      {conn.auto_provision_enabled && (
                        <span className="cc-chip" style={{ fontSize: 10.5 }}>
                          Auto-provisioning CI actif
                        </span>
                      )}
                      <span className="cc-chip" style={{ fontSize: 10.5 }}>
                        MR Note défaut: {conn.mr_note_enabled_default ? "ON" : "OFF"}
                      </span>
                    </div>
                  </div>

                  <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
                    <button
                      type="button"
                      className={`cc-btn ${isSelected ? "cc-btn-primary" : ""}`}
                      onClick={() => {
                        setSelectedConnId(conn.id);
                        setSelectedIds({});
                        setImportFeedback(null);
                      }}
                    >
                      <Download size={12} /> {isSelected ? "Sélectionnée" : "Importer depuis"}
                    </button>
                    {isAdmin && (
                      <>
                        <button
                          type="button"
                          className="cc-btn"
                          onClick={() => startEdit(conn)}
                          title="Modifier la connexion"
                        >
                          <Pencil size={12} /> Modifier
                        </button>
                        <button
                          type="button"
                          className="cc-btn"
                          onClick={() => deleteConnectionMutation.mutate(conn.id)}
                          disabled={deleteConnectionMutation.isPending}
                          title="Supprimer la connexion"
                        >
                          <Trash2 size={12} /> Supprimer
                        </button>
                      </>
                    )}
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </section>

      {isAdmin && (
        <section className="cc-card" data-testid="gitlab-connection-form-card">
          <h3 style={{ margin: "0 0 10px", fontSize: 14, color: "var(--text-strong)" }}>
            {editingId ? "Modifier la connexion GitLab" : "Ajouter une connexion GitLab"}
          </h3>
          <form
            onSubmit={(e) => {
              e.preventDefault();
              saveConnectionMutation.mutate();
            }}
            style={{ display: "flex", flexDirection: "column", gap: 10 }}
          >
            <div
              style={{
                display: "grid",
                gridTemplateColumns: "repeat(auto-fit, minmax(220px, 1fr))",
                gap: 8,
              }}
            >
              <label style={{ display: "flex", flexDirection: "column", gap: 4, fontSize: 12 }}>
                Nom d&apos;affichage
                <input
                  className="cc-input"
                  data-testid="gitlab-display-name-input"
                  placeholder="ex. GitLab Self-Managed Prod"
                  value={displayName}
                  onChange={(e) => setDisplayName(e.target.value)}
                  required
                />
              </label>

              <label style={{ display: "flex", flexDirection: "column", gap: 4, fontSize: 12 }}>
                URL de base GitLab (SaaS ou Self-Managed)
                <input
                  className="cc-input font-mono"
                  data-testid="gitlab-base-url-input"
                  placeholder="https://gitlab.com"
                  value={baseUrl}
                  onChange={(e) => setBaseUrl(e.target.value)}
                  required
                />
              </label>

              <label style={{ display: "flex", flexDirection: "column", gap: 4, fontSize: 12 }}>
                Type d&apos;authentification bot
                <select
                  className="cc-input"
                  data-testid="gitlab-auth-kind-select"
                  value={authKind}
                  onChange={(e) => setAuthKind(e.target.value as GitLabAuthKind)}
                >
                  <option value="service_account">{AUTH_KIND_LABELS.service_account}</option>
                  <option value="project_token">{AUTH_KIND_LABELS.project_token}</option>
                  <option value="group_token">{AUTH_KIND_LABELS.group_token}</option>
                </select>
              </label>

              <label style={{ display: "flex", flexDirection: "column", gap: 4, fontSize: 12 }}>
                Bot Token ({editingId ? "laisser vide pour conserver" : "chiffré AEAD"})
                <input
                  type="password"
                  className="cc-input font-mono"
                  data-testid="gitlab-access-token-input"
                  placeholder="PRIVATE-TOKEN"
                  value={accessToken}
                  onChange={(e) => setAccessToken(e.target.value)}
                  required={!editingId}
                  autoComplete="off"
                />
              </label>

              <label style={{ display: "flex", flexDirection: "column", gap: 4, fontSize: 12 }}>
                Webhook Secret (Standard Webhooks ou X-Gitlab-Token)
                <input
                  type="password"
                  className="cc-input font-mono"
                  placeholder="Optionnel (chiffré AEAD)"
                  value={webhookSecret}
                  onChange={(e) => setWebhookSecret(e.target.value)}
                  autoComplete="off"
                />
              </label>

              <label style={{ display: "flex", flexDirection: "column", gap: 4, fontSize: 12 }}>
                OIDC Audience dédiée (`aud`)
                <input
                  className="cc-input font-mono"
                  data-testid="gitlab-oidc-audience-input"
                  placeholder="https://ephor.example.internal"
                  value={oidcAudience}
                  onChange={(e) => setOidcAudience(e.target.value)}
                  required
                />
              </label>

              <label style={{ display: "flex", flexDirection: "column", gap: 4, fontSize: 12 }}>
                OIDC Issuer URL (défaut = Base URL)
                <input
                  className="cc-input font-mono"
                  placeholder="Optionnel"
                  value={oidcIssuerUrl}
                  onChange={(e) => setOidcIssuerUrl(e.target.value)}
                />
              </label>

              <label style={{ display: "flex", flexDirection: "column", gap: 4, fontSize: 12 }}>
                Namespace IDs autorisés (auto-provisioning CSV)
                <input
                  className="cc-input font-mono"
                  placeholder="ex. 700, 701 (vide = tous)"
                  value={allowedNamespacesCsv}
                  onChange={(e) => setAllowedNamespacesCsv(e.target.value)}
                />
              </label>
            </div>

            <div
              style={{
                display: "grid",
                gridTemplateColumns: "repeat(auto-fit, minmax(280px, 1fr))",
                gap: 8,
              }}
            >
              <label style={{ display: "flex", flexDirection: "column", gap: 4, fontSize: 12 }}>
                CA TLS privée PEM (optionnel — PKI Self-Managed)
                <textarea
                  className="cc-input font-mono"
                  rows={3}
                  placeholder="-----BEGIN CERTIFICATE-----"
                  value={extraCaPem}
                  onChange={(e) => setExtraCaPem(e.target.value)}
                />
              </label>

              <label style={{ display: "flex", flexDirection: "column", gap: 4, fontSize: 12 }}>
                JWKS hors-ligne épinglé JSON (optionnel — air-gapped OIDC)
                <textarea
                  className="cc-input font-mono"
                  rows={3}
                  placeholder='{"keys":[{"kty":"RSA","kid":"...","n":"...","e":"AQAB"}]}'
                  value={pinnedJwksText}
                  onChange={(e) => setPinnedJwksText(e.target.value)}
                />
              </label>
            </div>

            <div style={{ display: "flex", gap: 18, flexWrap: "wrap", alignItems: "center" }}>
              <label style={{ display: "inline-flex", alignItems: "center", gap: 6, fontSize: 12.5 }}>
                <input
                  type="checkbox"
                  checked={mrNoteDefault}
                  onChange={(e) => setMrNoteDefault(e.target.checked)}
                />
                Publier 1 MR Note de synthèse par défaut (anti-quick-actions)
              </label>

              <label style={{ display: "inline-flex", alignItems: "center", gap: 6, fontSize: 12.5 }}>
                <input
                  type="checkbox"
                  checked={autoProvision}
                  onChange={(e) => setAutoProvision(e.target.checked)}
                />
                Activer l&apos;auto-provisioning opt-in des projets au premier push CI OIDC
              </label>
            </div>

            <div style={{ display: "flex", gap: 8, alignItems: "center" }}>
              <button
                type="submit"
                className="cc-btn cc-btn-primary"
                data-testid="save-gitlab-connection-btn"
                disabled={saveConnectionMutation.isPending}
              >
                <Plus size={13} />{" "}
                {editingId ? "Enregistrer les modifications" : "Créer la connexion GitLab"}
              </button>
              {editingId && (
                <button type="button" className="cc-btn" onClick={resetForm}>
                  Annuler
                </button>
              )}
            </div>

            {connFeedback && (
              <div
                style={{
                  fontSize: 12,
                  color: connFeedback.kind === "ok" ? "#34d399" : "#f87171",
                }}
              >
                {connFeedback.text}
              </div>
            )}
          </form>
        </section>
      )}

      <section className="cc-card" data-testid="gitlab-guided-import-card">
        <div
          style={{
            display: "flex",
            justifyContent: "space-between",
            alignItems: "center",
            flexWrap: "wrap",
            gap: 10,
            marginBottom: 12,
          }}
        >
          <div>
            <h3
              style={{
                margin: 0,
                fontSize: 14,
                color: "var(--text-strong)",
                display: "flex",
                alignItems: "center",
                gap: 6,
              }}
            >
              <ShieldCheck size={15} /> Import guidé de projets GitLab
            </h3>
            <div style={{ fontSize: 11.5, color: "var(--text-muted)", marginTop: 2 }}>
              Lie chaque projet sur son <span className="font-mono">project_id</span> numérique
              immuable et configure sa branche par défaut et sa politique OIDC.
            </div>
          </div>

          {activeConnId && (
            <form
              onSubmit={(e) => {
                e.preventDefault();
                setSubmittedSearch(searchInput.trim());
              }}
              style={{ display: "flex", gap: 6, alignItems: "center" }}
            >
              <input
                className="cc-input"
                placeholder="Rechercher un dépôt GitLab..."
                value={searchInput}
                onChange={(e) => setSearchInput(e.target.value)}
                style={{ width: 220 }}
              />
              <button type="submit" className="cc-btn">
                <Search size={12} /> Filtrer
              </button>
              <button
                type="button"
                className="cc-btn"
                onClick={() => void remoteProjectsQuery.refetch()}
                disabled={remoteProjectsQuery.isFetching}
              >
                <RefreshCw size={12} /> Actualiser
              </button>
            </form>
          )}
        </div>

        {!activeConnId ? (
          <div style={{ fontSize: 12.5, color: "var(--text-muted)" }}>
            Configurez ou sélectionnez une connexion GitLab ci-dessus pour parcourir et importer des
            dépôts.
          </div>
        ) : (
          <div style={{ display: "flex", flexDirection: "column", gap: 12 }}>
            <div
              style={{
                display: "grid",
                gridTemplateColumns: "repeat(auto-fit, minmax(200px, 1fr))",
                gap: 8,
                padding: "10px 12px",
                borderRadius: 8,
                border: "1px solid var(--border-subtle)",
                background: "var(--bg-surface)",
              }}
            >
              <label style={{ display: "flex", flexDirection: "column", gap: 4, fontSize: 11.5 }}>
                MR Note (surcharge projet)
                <select
                  className="cc-input"
                  value={importMrNoteMode}
                  onChange={(e) =>
                    setImportMrNoteMode(e.target.value as "inherit" | "enabled" | "disabled")
                  }
                >
                  <option value="inherit">Hériter de la connexion</option>
                  <option value="enabled">Activée</option>
                  <option value="disabled">Désactivée</option>
                </select>
              </label>

              <label style={{ display: "flex", flexDirection: "column", gap: 4, fontSize: 11.5 }}>
                Subpath monorepo (optionnel)
                <input
                  className="cc-input font-mono"
                  placeholder="ex. services/api"
                  value={importSubpath}
                  onChange={(e) => setImportSubpath(e.target.value)}
                />
              </label>

              <label style={{ display: "flex", flexDirection: "column", gap: 4, fontSize: 11.5 }}>
                Forks autorisés (`source_project_id` CSV)
                <input
                  className="cc-input font-mono"
                  placeholder="Optionnel (bloqué par défaut)"
                  value={importAllowedSourcesCsv}
                  onChange={(e) => setImportAllowedSourcesCsv(e.target.value)}
                />
              </label>

              <label
                style={{
                  display: "inline-flex",
                  alignItems: "center",
                  gap: 6,
                  fontSize: 12,
                  alignSelf: "end",
                  paddingBottom: 6,
                }}
              >
                <input
                  type="checkbox"
                  checked={importRequireProtected}
                  onChange={(e) => setImportRequireProtected(e.target.checked)}
                />
                Exiger <span className="font-mono">ref_protected</span> (OIDC)
              </label>
            </div>

            {remoteProjectsQuery.isLoading ? (
              <div style={{ fontSize: 12.5, color: "var(--text-muted)" }}>
                Chargement des projets depuis l&apos;API GitLab...
              </div>
            ) : remoteProjectsQuery.isError ? (
              <div style={{ fontSize: 12.5, color: "#f87171" }}>
                {remoteProjectsQuery.error instanceof ApiClientError
                  ? remoteProjectsQuery.error.message
                  : "Impossible d'interroger l'API GitLab."}
              </div>
            ) : remoteProjects.length === 0 ? (
              <div style={{ fontSize: 12.5, color: "var(--text-muted)" }}>
                Aucun projet GitLab accessible trouvé.
              </div>
            ) : (
              <>
                <table style={{ width: "100%", borderCollapse: "collapse", fontSize: 12.5 }}>
                  <thead>
                    <tr
                      style={{
                        borderBottom: "1px solid var(--border-subtle)",
                        textAlign: "left",
                      }}
                    >
                      <th style={{ padding: "7px 8px", width: 32 }} />
                      <th style={{ padding: "7px 8px", color: "var(--text-dim)" }}>ID immuable</th>
                      <th style={{ padding: "7px 8px", color: "var(--text-dim)" }}>
                        Dépôt (`path_with_namespace`)
                      </th>
                      <th style={{ padding: "7px 8px", color: "var(--text-dim)" }}>
                        Branche défaut
                      </th>
                      <th style={{ padding: "7px 8px", color: "var(--text-dim)" }}>Statut</th>
                    </tr>
                  </thead>
                  <tbody>
                    {remoteProjects.map((rp) => (
                      <tr
                        key={rp.gitlab_project_id}
                        style={{ borderBottom: "1px solid var(--border-row)" }}
                      >
                        <td style={{ padding: "8px" }}>
                          <input
                            type="checkbox"
                            disabled={rp.already_imported}
                            checked={Boolean(selectedIds[rp.gitlab_project_id])}
                            onChange={(e) =>
                              setSelectedIds((prev) => ({
                                ...prev,
                                [rp.gitlab_project_id]: e.target.checked,
                              }))
                            }
                            aria-label={`Sélectionner ${rp.path_with_namespace}`}
                          />
                        </td>
                        <td className="font-mono" style={{ padding: "8px" }}>
                          #{rp.gitlab_project_id}
                        </td>
                        <td style={{ padding: "8px" }}>
                          <div style={{ fontWeight: 600, color: "var(--text-strong)" }}>
                            {rp.name}
                          </div>
                          <div
                            className="font-mono"
                            style={{ fontSize: 11, color: "var(--text-muted)" }}
                          >
                            {rp.path_with_namespace}
                          </div>
                        </td>
                        <td className="font-mono" style={{ padding: "8px" }}>
                          {rp.default_branch}
                        </td>
                        <td style={{ padding: "8px" }}>
                          {rp.already_imported ? (
                            <span
                              style={{
                                display: "inline-flex",
                                alignItems: "center",
                                gap: 4,
                                fontSize: 11.5,
                                color: "#34d399",
                              }}
                            >
                              <CheckCircle2 size={13} /> Importé ({rp.linked_project_slug})
                            </span>
                          ) : (
                            <span style={{ fontSize: 11.5, color: "var(--text-muted)" }}>
                              Disponible
                            </span>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>

                <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
                  <button
                    type="button"
                    className="cc-btn cc-btn-primary"
                    data-testid="import-selected-gitlab-btn"
                    disabled={chosenProjectIds.length === 0 || importMutation.isPending}
                    onClick={() => importMutation.mutate(chosenProjectIds)}
                  >
                    <Download size={13} /> Importer la sélection ({chosenProjectIds.length})
                  </button>
                  {importFeedback && (
                    <span
                      style={{
                        fontSize: 12,
                        color: importFeedback.kind === "ok" ? "#34d399" : "#f87171",
                      }}
                    >
                      {importFeedback.text}
                    </span>
                  )}
                </div>
              </>
            )}
          </div>
        )}
      </section>
    </div>
  );
}
