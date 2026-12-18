import { useMemo, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  CheckCircle2,
  Copy,
  Download,
  GitBranch,
  Lock,
  Plus,
  RefreshCw,
  ShieldCheck,
  Trash2,
} from "lucide-react";

import { api, ApiClientError } from "../../api/client";
import type { AdminTabProps } from "../../extensions/registry";
import type {
  GitHubImportableRepoResponse,
  GitHubInstallationResponse,
  GitHubProjectLinkResponse,
} from "../../types/domain";
import { effectiveOrgRole, roleSatisfies } from "../../types/domain";

export function GitHubIntegrationTab({ me, organization }: AdminTabProps) {
  const queryClient = useQueryClient();
  const isAdmin = roleSatisfies(effectiveOrgRole(me, organization.id), "admin");

  const [selectedInstallationId, setSelectedInstallationId] = useState<string | null>(null);
  const [editingId, setEditingId] = useState<string | null>(null);

  // GitHub App configuration form state
  const [name, setName] = useState("GitHub App");
  const [appId, setAppId] = useState("");
  const [clientId, setClientId] = useState("");
  const [installationId, setInstallationId] = useState("");
  const [apiBaseUrl, setApiBaseUrl] = useState("https://api.github.com");
  const [privateKeyPem, setPrivateKeyPem] = useState("");
  const [webhookSecret, setWebhookSecret] = useState("");
  const [customCaPem, setCustomCaPem] = useState("");
  const [oidcIssuerUrl, setOidcIssuerUrl] = useState("https://token.actions.githubusercontent.com");
  const [oidcAudience, setOidcAudience] = useState(() => window.location.origin);
  const [oidcAllowedOwnerId, setOidcAllowedOwnerId] = useState("");
  const [pinnedJwksText, setPinnedJwksText] = useState("");
  const [autoProvision, setAutoProvision] = useState(false);
  const [prCommentDefault, setPrCommentDefault] = useState(true);
  const [formError, setFormError] = useState<string | null>(null);
  const [formSuccess, setFormSuccess] = useState<string | null>(null);

  // Guided repository import state
  const [repoFilter, setRepoFilter] = useState("");
  const [selectedRepoIds, setSelectedRepoIds] = useState<Record<number, boolean>>({});
  const [slugOverrides, setSlugOverrides] = useState<Record<number, string>>({});
  const [importError, setImportError] = useState<string | null>(null);
  const [importSuccess, setImportSuccess] = useState<string | null>(null);
  const [copiedWebhookId, setCopiedWebhookId] = useState<string | null>(null);

  const installationsQuery = useQuery({
    queryKey: ["github-installations", organization.slug],
    queryFn: () => api.listGitHubInstallations(organization.slug),
  });

  const installations = installationsQuery.data ?? [];
  const activeInstallation =
    installations.find((inst) => inst.id === selectedInstallationId) ?? installations[0] ?? null;

  const reposQuery = useQuery({
    queryKey: ["github-repos", organization.slug, activeInstallation?.id],
    queryFn: () => api.listGitHubInstallationRepositories(organization.slug, activeInstallation!.id),
    enabled: Boolean(activeInstallation),
    retry: false,
  });

  const linksQuery = useQuery({
    queryKey: ["github-links", organization.slug, activeInstallation?.id],
    queryFn: () => api.listGitHubInstallationLinks(organization.slug, activeInstallation!.id),
    enabled: Boolean(activeInstallation),
  });

  const filteredRepos = useMemo(() => {
    const q = repoFilter.trim().toLowerCase();
    const list = reposQuery.data ?? [];
    if (!q) return list;
    return list.filter(
      (r) =>
        r.full_name.toLowerCase().includes(q) ||
        String(r.repository_id).includes(q) ||
        r.default_branch.toLowerCase().includes(q),
    );
  }, [reposQuery.data, repoFilter]);

  function resetForm() {
    setEditingId(null);
    setName("GitHub App");
    setAppId("");
    setClientId("");
    setInstallationId("");
    setApiBaseUrl("https://api.github.com");
    setPrivateKeyPem("");
    setWebhookSecret("");
    setCustomCaPem("");
    setOidcIssuerUrl("https://token.actions.githubusercontent.com");
    setOidcAudience(window.location.origin);
    setOidcAllowedOwnerId("");
    setPinnedJwksText("");
    setAutoProvision(false);
    setPrCommentDefault(true);
    setFormError(null);
  }

  function startEdit(inst: GitHubInstallationResponse) {
    setEditingId(inst.id);
    setName(inst.name);
    setAppId(String(inst.app_id));
    setClientId(inst.client_id ?? "");
    setInstallationId(String(inst.installation_id));
    setApiBaseUrl(inst.api_base_url);
    setPrivateKeyPem("");
    setWebhookSecret("");
    setCustomCaPem("");
    setOidcIssuerUrl(inst.oidc_issuer_url);
    setOidcAudience(inst.oidc_audience);
    setOidcAllowedOwnerId(inst.oidc_allowed_owner_id ? String(inst.oidc_allowed_owner_id) : "");
    setPinnedJwksText("");
    setAutoProvision(inst.auto_provision_enabled);
    setPrCommentDefault(inst.pr_comment_enabled_default);
    setFormError(null);
    setFormSuccess(null);
  }

  const saveMutation = useMutation({
    mutationFn: async () => {
      const parsedAppId = Number.parseInt(appId.trim(), 10);
      const parsedInstId = Number.parseInt(installationId.trim(), 10);
      if (!Number.isFinite(parsedAppId) || parsedAppId <= 0) {
        throw new Error("App ID doit être un entier positif.");
      }
      if (!Number.isFinite(parsedInstId) || parsedInstId <= 0) {
        throw new Error("Installation ID doit être un entier positif.");
      }

      let parsedOwnerId: number | null = null;
      if (oidcAllowedOwnerId.trim()) {
        const val = Number.parseInt(oidcAllowedOwnerId.trim(), 10);
        if (!Number.isFinite(val) || val <= 0) {
          throw new Error("OIDC Owner ID doit être un entier positif.");
        }
        parsedOwnerId = val;
      }

      let pinnedJwks: unknown = undefined;
      if (pinnedJwksText.trim()) {
        try {
          pinnedJwks = JSON.parse(pinnedJwksText);
        } catch {
          throw new Error("Pinned JWKS JSON invalide.");
        }
      }

      if (editingId) {
        return api.updateGitHubInstallation(organization.slug, editingId, {
          name: name.trim() || "GitHub App",
          app_id: parsedAppId,
          client_id: clientId.trim(),
          installation_id: parsedInstId,
          api_base_url: apiBaseUrl.trim() || "https://api.github.com",
          private_key_pem: privateKeyPem.trim() ? privateKeyPem : undefined,
          webhook_secret: webhookSecret.trim() ? webhookSecret : undefined,
          custom_ca_pem: customCaPem.trim() ? customCaPem : undefined,
          oidc_issuer_url: oidcIssuerUrl.trim() || "https://token.actions.githubusercontent.com",
          oidc_audience: oidcAudience.trim(),
          pinned_jwks_json: pinnedJwks,
          oidc_allowed_owner_id: parsedOwnerId,
          clear_oidc_allowed_owner_id: !oidcAllowedOwnerId.trim(),
          auto_provision_enabled: autoProvision,
          pr_comment_enabled_default: prCommentDefault,
        });
      }

      if (!privateKeyPem.trim()) {
        throw new Error("La clé privée RSA PEM de la GitHub App est requise.");
      }

      return api.createGitHubInstallation(organization.slug, {
        name: name.trim() || "GitHub App",
        app_id: parsedAppId,
        client_id: clientId.trim() || null,
        installation_id: parsedInstId,
        api_base_url: apiBaseUrl.trim() || "https://api.github.com",
        private_key_pem: privateKeyPem,
        webhook_secret: webhookSecret.trim() || null,
        custom_ca_pem: customCaPem.trim() || null,
        oidc_issuer_url: oidcIssuerUrl.trim() || "https://token.actions.githubusercontent.com",
        oidc_audience: oidcAudience.trim() || null,
        pinned_jwks_json: pinnedJwks,
        oidc_allowed_owner_id: parsedOwnerId,
        auto_provision_enabled: autoProvision,
        pr_comment_enabled_default: prCommentDefault,
      });
    },
    onSuccess: (saved) => {
      setSelectedInstallationId(saved.id);
      setFormSuccess(
        editingId
          ? `Installation « ${saved.name} » mise à jour.`
          : `Installation « ${saved.name} » enregistrée (clé privée chiffrée AEAD).`,
      );
      resetForm();
      void queryClient.invalidateQueries({ queryKey: ["github-installations", organization.slug] });
    },
    onError: (err) => {
      setFormSuccess(null);
      setFormError(
        err instanceof ApiClientError
          ? err.message
          : err instanceof Error
            ? err.message
            : "Erreur lors de l'enregistrement de la GitHub App.",
      );
    },
  });

  const deleteMutation = useMutation({
    mutationFn: (id: string) => api.deleteGitHubInstallation(organization.slug, id),
    onSuccess: (_, deletedId) => {
      if (selectedInstallationId === deletedId) {
        setSelectedInstallationId(null);
      }
      if (editingId === deletedId) {
        resetForm();
      }
      void queryClient.invalidateQueries({ queryKey: ["github-installations", organization.slug] });
    },
  });

  const importMutation = useMutation({
    mutationFn: async (repos: GitHubImportableRepoResponse[]) => {
      if (!activeInstallation) throw new Error("Aucune installation sélectionnée.");
      return api.importGitHubRepositories(organization.slug, activeInstallation.id, {
        repositories: repos.map((repo) => ({
          repository_id: repo.repository_id,
          repository_owner_id: repo.repository_owner_id,
          repo_full_name: repo.full_name,
          default_branch: repo.default_branch,
          slug: slugOverrides[repo.repository_id]?.trim() || null,
          name: repo.name,
        })),
      });
    },
    onSuccess: (res) => {
      setSelectedRepoIds({});
      setImportError(null);
      setImportSuccess(
        `${res.imported.length} dépôt(s) importé(s) et lié(s) sur repository_id immuable.`,
      );
      void queryClient.invalidateQueries({
        queryKey: ["github-repos", organization.slug, activeInstallation?.id],
      });
      void queryClient.invalidateQueries({
        queryKey: ["github-links", organization.slug, activeInstallation?.id],
      });
      void queryClient.invalidateQueries({ queryKey: ["github-installations", organization.slug] });
      void queryClient.invalidateQueries({ queryKey: ["projects", organization.slug] });
    },
    onError: (err) => {
      setImportSuccess(null);
      setImportError(
        err instanceof ApiClientError ? err.message : "Erreur lors de l'import des dépôts.",
      );
    },
  });

  const updateLinkMutation = useMutation({
    mutationFn: ({
      projectSlug,
      prComment,
    }: {
      projectSlug: string;
      prComment: boolean | null;
    }) =>
      api.updateGitHubProjectLink(organization.slug, projectSlug, {
        pr_comment_enabled: prComment,
      }),
    onSuccess: () => {
      void queryClient.invalidateQueries({
        queryKey: ["github-links", organization.slug, activeInstallation?.id],
      });
    },
  });

  function toggleRepoSelection(repoId: number) {
    setSelectedRepoIds((prev) => ({ ...prev, [repoId]: !prev[repoId] }));
  }

  const chosenRepos = useMemo(() => {
    const all = reposQuery.data ?? [];
    return all.filter((r) => !r.already_imported && selectedRepoIds[r.repository_id]);
  }, [reposQuery.data, selectedRepoIds]);

  function copyWebhook(inst: GitHubInstallationResponse) {
    const fullUrl = inst.webhook_url.startsWith("http")
      ? inst.webhook_url
      : `${window.location.origin}${inst.webhook_url}`;
    void navigator.clipboard?.writeText(fullUrl);
    setCopiedWebhookId(inst.id);
    window.setTimeout(() => setCopiedWebhookId(null), 2000);
  }

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 18 }} data-testid="github-tab">
      {isAdmin && (
        <section className="cc-card">
          <div
            style={{
              display: "flex",
              alignItems: "center",
              justifyContent: "space-between",
              marginBottom: 12,
            }}
          >
            <div>
              <h3 style={{ margin: 0, fontSize: 14, color: "var(--text-strong)" }}>
                {editingId
                  ? "Modifier la GitHub App / GHES"
                  : "Configurer une GitHub App (github.com & GHES)"}
              </h3>
              <div style={{ fontSize: 12, color: "var(--text-muted)", marginTop: 2 }}>
                Permissions minimales : checks:write, pull_requests:write, metadata:read — zéro
                dépendance GHAS.
              </div>
            </div>
            {editingId && (
              <button type="button" className="cc-btn" onClick={resetForm}>
                Annuler l&apos;édition
              </button>
            )}
          </div>

          <form
            onSubmit={(e) => {
              e.preventDefault();
              saveMutation.mutate();
            }}
            style={{ display: "flex", flexDirection: "column", gap: 10 }}
          >
            <div
              style={{
                display: "grid",
                gridTemplateColumns: "1fr 130px 150px 160px",
                gap: 8,
              }}
            >
              <input
                className="cc-input"
                data-testid="gh-name-input"
                placeholder="Nom (ex. GitHub Corp)"
                value={name}
                onChange={(e) => setName(e.target.value)}
                required
              />
              <input
                className="cc-input font-mono"
                data-testid="gh-app-id-input"
                placeholder="App ID"
                value={appId}
                onChange={(e) => setAppId(e.target.value)}
                required
              />
              <input
                className="cc-input font-mono"
                data-testid="gh-installation-id-input"
                placeholder="Installation ID"
                value={installationId}
                onChange={(e) => setInstallationId(e.target.value)}
                required
              />
              <input
                className="cc-input font-mono"
                placeholder="Client ID (optionnel)"
                value={clientId}
                onChange={(e) => setClientId(e.target.value)}
              />
            </div>

            <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr 1fr 180px", gap: 8 }}>
              <input
                className="cc-input font-mono"
                data-testid="gh-api-base-url-input"
                placeholder="API Base URL (https://api.github.com ou GHES /api/v3)"
                value={apiBaseUrl}
                onChange={(e) => setApiBaseUrl(e.target.value)}
                required
              />
              <input
                className="cc-input font-mono"
                placeholder="OIDC Issuer URL"
                value={oidcIssuerUrl}
                onChange={(e) => setOidcIssuerUrl(e.target.value)}
                required
              />
              <input
                className="cc-input font-mono"
                data-testid="gh-oidc-audience-input"
                placeholder="OIDC Audience dédiée (aud)"
                value={oidcAudience}
                onChange={(e) => setOidcAudience(e.target.value)}
                required
              />
              <input
                className="cc-input font-mono"
                placeholder="Owner ID OIDC (optionnel)"
                value={oidcAllowedOwnerId}
                onChange={(e) => setOidcAllowedOwnerId(e.target.value)}
              />
            </div>

            <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 8 }}>
              <textarea
                className="cc-input font-mono"
                data-testid="gh-private-key-input"
                rows={4}
                placeholder={
                  editingId
                    ? "Clé privée RSA PEM (laisser vide pour conserver la clé chiffrée actuelle)"
                    : "Clé privée RSA PEM de la GitHub App (chiffrée AES-256-GCM)"
                }
                value={privateKeyPem}
                onChange={(e) => setPrivateKeyPem(e.target.value)}
                required={!editingId}
              />
              <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
                <input
                  type="password"
                  className="cc-input font-mono"
                  data-testid="gh-webhook-secret-input"
                  placeholder={
                    editingId
                      ? "Secret webhook HMAC-SHA256 (laisser vide pour conserver)"
                      : "Secret webhook X-Hub-Signature-256 (optionnel)"
                  }
                  value={webhookSecret}
                  onChange={(e) => setWebhookSecret(e.target.value)}
                />
                <textarea
                  className="cc-input font-mono"
                  rows={2}
                  placeholder="CA TLS PEM privée pour GHES (optionnel)"
                  value={customCaPem}
                  onChange={(e) => setCustomCaPem(e.target.value)}
                />
              </div>
            </div>

            <textarea
              className="cc-input font-mono"
              rows={2}
              placeholder='JWKS JSON épinglé hors-ligne pour mode air-gapped (optionnel, ex. {"keys":[...]})'
              value={pinnedJwksText}
              onChange={(e) => setPinnedJwksText(e.target.value)}
            />

            <div
              style={{
                display: "flex",
                alignItems: "center",
                justifyContent: "space-between",
                flexWrap: "wrap",
                gap: 12,
              }}
            >
              <div style={{ display: "flex", gap: 18, fontSize: 12.5, color: "var(--text-main)" }}>
                <label style={{ display: "inline-flex", alignItems: "center", gap: 6 }}>
                  <input
                    type="checkbox"
                    checked={prCommentDefault}
                    onChange={(e) => setPrCommentDefault(e.target.checked)}
                  />
                  Commentaire PR idempotent activé par défaut
                </label>
                <label style={{ display: "inline-flex", alignItems: "center", gap: 6 }}>
                  <input
                    type="checkbox"
                    checked={autoProvision}
                    onChange={(e) => setAutoProvision(e.target.checked)}
                  />
                  Auto-provisioning CI OIDC (opt-in)
                </label>
              </div>

              <button
                type="submit"
                className="cc-btn cc-btn-primary"
                data-testid="gh-save-installation-btn"
                disabled={saveMutation.isPending}
              >
                <Plus size={13} /> {editingId ? "Enregistrer les modifications" : "Ajouter la GitHub App"}
              </button>
            </div>

            {formError && <div style={{ fontSize: 12, color: "#f87171" }}>{formError}</div>}
            {formSuccess && <div style={{ fontSize: 12, color: "#34d399" }}>{formSuccess}</div>}
          </form>
        </section>
      )}

      <section className="cc-card" data-testid="gh-installations-list">
        <h3 style={{ margin: "0 0 12px", fontSize: 14, color: "var(--text-strong)" }}>
          Installations GitHub / GHES configurées ({installations.length})
        </h3>
        {installations.length === 0 ? (
          <div style={{ fontSize: 12.5, color: "var(--text-muted)" }}>
            Aucune GitHub App configurée pour cette Organization.
          </div>
        ) : (
          <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
            {installations.map((inst) => {
              const isSelected = activeInstallation?.id === inst.id;
              return (
                <div
                  key={inst.id}
                  style={{
                    padding: "10px 12px",
                    borderRadius: 8,
                    border: isSelected
                      ? "1px solid var(--accent)"
                      : "1px solid var(--border-subtle)",
                    background: "var(--bg-surface-2)",
                    display: "flex",
                    alignItems: "center",
                    justifyContent: "space-between",
                    flexWrap: "wrap",
                    gap: 10,
                  }}
                >
                  <div style={{ display: "flex", flexDirection: "column", gap: 4 }}>
                    <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                      <GitBranch size={14} />
                      <strong style={{ fontSize: 13, color: "var(--text-strong)" }}>
                        {inst.name}
                      </strong>
                      <span className="font-mono" style={{ fontSize: 11.5, color: "var(--text-muted)" }}>
                        App #{inst.app_id} · Inst #{inst.installation_id}
                      </span>
                    </div>
                    <div className="font-mono" style={{ fontSize: 11.5, color: "var(--text-muted)" }}>
                      API: {inst.api_base_url} · OIDC aud: {inst.oidc_audience}
                    </div>
                    <div style={{ display: "flex", gap: 6, flexWrap: "wrap", fontSize: 11 }}>
                      <span className="cc-chip">
                        {inst.linked_projects_count} projet(s) lié(s)
                      </span>
                      {inst.has_webhook_secret && (
                        <span className="cc-chip">
                          <ShieldCheck size={11} /> Webhook HMAC-SHA256
                        </span>
                      )}
                      {inst.has_custom_ca && <span className="cc-chip">CA Privée GHES</span>}
                      {inst.has_pinned_jwks && <span className="cc-chip">JWKS Hors-ligne</span>}
                      {inst.auto_provision_enabled && (
                        <span className="cc-chip">Auto-provision OIDC</span>
                      )}
                    </div>
                  </div>

                  <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
                    <button
                      type="button"
                      className="cc-btn"
                      onClick={() => copyWebhook(inst)}
                      title="Copier l'URL du webhook entrant"
                    >
                      <Copy size={12} />{" "}
                      {copiedWebhookId === inst.id ? "Copié !" : "Webhook URL"}
                    </button>
                    <button
                      type="button"
                      className={`cc-btn ${isSelected ? "cc-btn-primary" : ""}`}
                      onClick={() => {
                        setSelectedInstallationId(inst.id);
                        setImportError(null);
                        setImportSuccess(null);
                      }}
                    >
                      <Download size={12} /> Importer des dépôts
                    </button>
                    {isAdmin && (
                      <>
                        <button type="button" className="cc-btn" onClick={() => startEdit(inst)}>
                          Modifier
                        </button>
                        <button
                          type="button"
                          className="cc-btn"
                          onClick={() => deleteMutation.mutate(inst.id)}
                          disabled={deleteMutation.isPending}
                          title="Supprimer cette installation GitHub"
                        >
                          <Trash2 size={12} />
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

      {activeInstallation && (
        <section className="cc-card" data-testid="gh-repo-import-card">
          <div
            style={{
              display: "flex",
              alignItems: "center",
              justifyContent: "space-between",
              flexWrap: "wrap",
              gap: 10,
              marginBottom: 12,
            }}
          >
            <div>
              <h3 style={{ margin: 0, fontSize: 14, color: "var(--text-strong)" }}>
                Import guidé de dépôts — {activeInstallation.name}
              </h3>
              <div style={{ fontSize: 12, color: "var(--text-muted)", marginTop: 2 }}>
                Chaque projet importé est ancré sur son <code className="font-mono">repository_id</code>{" "}
                immuable et sa branche par défaut.
              </div>
            </div>
            <div style={{ display: "flex", gap: 8, alignItems: "center" }}>
              <input
                className="cc-input"
                placeholder="Filtrer un dépôt..."
                value={repoFilter}
                onChange={(e) => setRepoFilter(e.target.value)}
                style={{ width: 210 }}
              />
              <button
                type="button"
                className="cc-btn"
                onClick={() => void reposQuery.refetch()}
                disabled={reposQuery.isFetching}
              >
                <RefreshCw size={12} /> Actualiser
              </button>
              <button
                type="button"
                className="cc-btn cc-btn-primary"
                data-testid="gh-import-selected-btn"
                disabled={chosenRepos.length === 0 || importMutation.isPending}
                onClick={() => importMutation.mutate(chosenRepos)}
              >
                <Download size={12} /> Importer ({chosenRepos.length})
              </button>
            </div>
          </div>

          {importError && (
            <div style={{ fontSize: 12, color: "#f87171", marginBottom: 8 }}>{importError}</div>
          )}
          {importSuccess && (
            <div style={{ fontSize: 12, color: "#34d399", marginBottom: 8 }}>{importSuccess}</div>
          )}

          {reposQuery.isLoading ? (
            <div style={{ fontSize: 12.5, color: "var(--text-muted)" }}>
              Chargement des dépôts de l&apos;installation GitHub…
            </div>
          ) : reposQuery.isError ? (
            <div style={{ fontSize: 12.5, color: "#f87171" }}>
              {reposQuery.error instanceof ApiClientError
                ? reposQuery.error.message
                : "Impossible de joindre l'API GitHub pour lister les dépôts."}
            </div>
          ) : filteredRepos.length === 0 ? (
            <div style={{ fontSize: 12.5, color: "var(--text-muted)" }}>
              Aucun dépôt trouvé pour cette installation.
            </div>
          ) : (
            <table style={{ width: "100%", borderCollapse: "collapse", fontSize: 12.5 }}>
              <thead>
                <tr style={{ borderBottom: "1px solid var(--border-subtle)", textAlign: "left" }}>
                  <th style={{ padding: "7px 8px", width: 32 }} />
                  <th style={{ padding: "7px 8px", color: "var(--text-dim)" }}>Dépôt</th>
                  <th style={{ padding: "7px 8px", color: "var(--text-dim)" }}>ID immuable</th>
                  <th style={{ padding: "7px 8px", color: "var(--text-dim)" }}>Branche défaut</th>
                  <th style={{ padding: "7px 8px", color: "var(--text-dim)" }}>Slug projet</th>
                  <th style={{ padding: "7px 8px", color: "var(--text-dim)" }}>Statut</th>
                </tr>
              </thead>
              <tbody>
                {filteredRepos.map((repo) => (
                  <tr
                    key={repo.repository_id}
                    style={{ borderBottom: "1px solid var(--border-row)" }}
                  >
                    <td style={{ padding: "8px" }}>
                      <input
                        type="checkbox"
                        disabled={repo.already_imported}
                        checked={Boolean(selectedRepoIds[repo.repository_id])}
                        onChange={() => toggleRepoSelection(repo.repository_id)}
                      />
                    </td>
                    <td style={{ padding: "8px" }}>
                      <div style={{ display: "flex", alignItems: "center", gap: 6 }}>
                        <strong style={{ color: "var(--text-strong)" }}>{repo.full_name}</strong>
                        {repo.private && <Lock size={11} style={{ color: "var(--text-muted)" }} />}
                      </div>
                    </td>
                    <td className="font-mono" style={{ padding: "8px", color: "var(--text-muted)" }}>
                      {repo.repository_id}
                    </td>
                    <td className="font-mono" style={{ padding: "8px" }}>
                      {repo.default_branch}
                    </td>
                    <td style={{ padding: "8px" }}>
                      {repo.already_imported ? (
                        <span className="font-mono" style={{ color: "var(--text-muted)" }}>
                          {repo.linked_project_slug ?? "—"}
                        </span>
                      ) : (
                        <input
                          className="cc-input font-mono"
                          style={{ padding: "4px 7px", fontSize: 12, width: 160 }}
                          placeholder={repo.name.toLowerCase()}
                          value={slugOverrides[repo.repository_id] ?? ""}
                          onChange={(e) =>
                            setSlugOverrides((prev) => ({
                              ...prev,
                              [repo.repository_id]: e.target.value,
                            }))
                          }
                        />
                      )}
                    </td>
                    <td style={{ padding: "8px" }}>
                      {repo.already_imported ? (
                        <span
                          style={{
                            display: "inline-flex",
                            alignItems: "center",
                            gap: 4,
                            color: "#34d399",
                            fontSize: 12,
                          }}
                        >
                          <CheckCircle2 size={12} /> Importé
                        </span>
                      ) : (
                        <span style={{ color: "var(--text-muted)", fontSize: 12 }}>Disponible</span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </section>
      )}

      {activeInstallation && (linksQuery.data?.length ?? 0) > 0 && (
        <section className="cc-card" data-testid="gh-linked-projects-card">
          <h3 style={{ margin: "0 0 12px", fontSize: 14, color: "var(--text-strong)" }}>
            Projets liés à {activeInstallation.name} ({linksQuery.data?.length ?? 0})
          </h3>
          <table style={{ width: "100%", borderCollapse: "collapse", fontSize: 12.5 }}>
            <thead>
              <tr style={{ borderBottom: "1px solid var(--border-subtle)", textAlign: "left" }}>
                <th style={{ padding: "7px 8px", color: "var(--text-dim)" }}>Projet</th>
                <th style={{ padding: "7px 8px", color: "var(--text-dim)" }}>Dépôt GitHub</th>
                <th style={{ padding: "7px 8px", color: "var(--text-dim)" }}>ID immuable</th>
                <th style={{ padding: "7px 8px", color: "var(--text-dim)" }}>Commentaire PR</th>
              </tr>
            </thead>
            <tbody>
              {(linksQuery.data ?? []).map((link: GitHubProjectLinkResponse) => (
                <tr key={link.project_id} style={{ borderBottom: "1px solid var(--border-row)" }}>
                  <td style={{ padding: "8px" }}>
                    <div style={{ fontWeight: 600, color: "var(--text-strong)" }}>
                      {link.project_name}
                    </div>
                    <div className="font-mono" style={{ fontSize: 11, color: "var(--text-muted)" }}>
                      {link.project_slug} · {link.default_branch}
                    </div>
                  </td>
                  <td className="font-mono" style={{ padding: "8px" }}>
                    {link.repo_full_name}
                  </td>
                  <td className="font-mono" style={{ padding: "8px", color: "var(--text-muted)" }}>
                    {link.repository_id}
                  </td>
                  <td style={{ padding: "8px" }}>
                    <select
                      className="cc-input"
                      aria-label={`Commentaire PR pour ${link.project_slug}`}
                      style={{ padding: "4px 7px", fontSize: 12 }}
                      value={
                        link.pr_comment_enabled === null || link.pr_comment_enabled === undefined
                          ? "inherit"
                          : link.pr_comment_enabled
                            ? "enabled"
                            : "disabled"
                      }
                      onChange={(e) => {
                        const v = e.target.value;
                        updateLinkMutation.mutate({
                          projectSlug: link.project_slug,
                          prComment: v === "inherit" ? null : v === "enabled",
                        });
                      }}
                    >
                      <option value="inherit">
                        Hérité ({activeInstallation.pr_comment_enabled_default ? "Activé" : "Désactivé"})
                      </option>
                      <option value="enabled">Activé</option>
                      <option value="disabled">Désactivé</option>
                    </select>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </section>
      )}
    </div>
  );
}
