import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  Copy,
  FolderSearch,
  GitBranch,
  Plus,
  ShieldCheck,
  Trash2,
} from "lucide-react";

import { api, ApiClientError } from "../../api/client";
import type { AdminTabProps } from "../../extensions/registry";
import type {
  GitHubInstallationResponse,
  GitHubProjectLinkResponse,
} from "../../types/domain";
import { effectiveOrgRole, roleSatisfies } from "../../types/domain";
import { ConfirmDialog } from "../ConfirmDialog";
import { AdminWizardModal } from "./AdminWizardModal";
import {
  AdminListWithDetails,
  integrationHealthDetails,
  integrationStatus,
} from "./AdminListWithDetails";
import { GitHubProjectImportModal } from "./GitHubProjectImportModal";
import { IntegrationHealthBadge } from "./IntegrationHealthBadge";
import { PublicScmProviderPanel } from "./PublicScmProviderPanel";
import { ScmSourceModeSelector, type ScmIntegrationMode } from "./ScmSourceModeSelector";
import { useIntegrationHealth } from "./useIntegrationHealth";

const POSITIVE_ID_PATTERN = "[0-9]*[1-9][0-9]*";
const positiveId = new RegExp(`^${POSITIVE_ID_PATTERN}$`);

function parsePositiveId(value: string): number | null {
  const raw = value.trim();
  const parsed = Number(raw);
  return positiveId.test(raw) && Number.isSafeInteger(parsed) ? parsed : null;
}

export function GitHubIntegrationTab({ me, organization }: AdminTabProps) {
  const queryClient = useQueryClient();
  const isAdmin = roleSatisfies(effectiveOrgRole(me, organization.id), "admin");
  const [sourceMode, setSourceMode] = useState<ScmIntegrationMode>("public");

  const [selectedInstallationId, setSelectedInstallationId] = useState<string | null>(null);
  const [editingId, setEditingId] = useState<string | null>(null);
  const [editorOpen, setEditorOpen] = useState(false);
  const [formVersion, setFormVersion] = useState(0);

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
  const [serverScanEnabled, setServerScanEnabled] = useState(false);
  const [formFeedback, setFormFeedback] = useState<{ kind: "ok" | "err"; text: string } | null>(null);
  const [installationToDelete, setInstallationToDelete] =
    useState<GitHubInstallationResponse | null>(null);

  const [importInstallation, setImportInstallation] =
    useState<GitHubInstallationResponse | null>(null);
  const [importFeedback, setImportFeedback] = useState<string | null>(null);
  const [copiedWebhookId, setCopiedWebhookId] = useState<string | null>(null);

  const installationsQuery = useQuery({
    queryKey: ["github-installations", organization.slug],
    queryFn: () => api.listGitHubInstallations(organization.slug),
  });
  const integrationHealth = useIntegrationHealth(organization.slug);

  const installations = installationsQuery.data ?? [];
  const cardItems = installations.map((installation) => {
    const health = integrationHealth.healthById.get(installation.id);
    const status = integrationStatus(health, {
      loading: integrationHealth.isLoading,
      unavailable: integrationHealth.unavailable,
    });
    return {
      id: installation.id,
      testId: `gh-inst-${installation.id}`,
      selectorTestId: `gh-inst-select-${installation.id}`,
      name: installation.name,
      kind: "GitHub App / GHES",
      subtitle: installation.api_base_url,
      summary: `${installation.linked_projects_count} projet(s) lié(s) · App #${installation.app_id} · Installation #${installation.installation_id}`,
      statusLabel: status.label,
      statusTone: status.tone,
      statusContent: (
        <IntegrationHealthBadge
          health={health}
          loading={integrationHealth.isLoading}
          unavailable={integrationHealth.unavailable}
          testId={`github-health-${installation.id}`}
        />
      ),
      badges: (
        <>
          {installation.has_webhook_secret && (
            <span className="cc-chip">
              <ShieldCheck size={11} /> Webhook HMAC-SHA256
            </span>
          )}
          {installation.has_custom_ca && <span className="cc-chip">CA Privée GHES</span>}
          {installation.has_pinned_jwks && <span className="cc-chip">JWKS Hors-ligne</span>}
          {installation.auto_provision_enabled && (
            <span className="cc-chip">Auto-provision OIDC</span>
          )}
          {installation.server_scan_enabled && (
            <span
              className="cc-chip"
              data-testid={`gh-server-scan-badge-${installation.id}`}
              style={{ background: "var(--pil-sast-bg)", color: "var(--pil-sast-fg)" }}
            >
              Analyse serveur active
            </span>
          )}
        </>
      ),
      details: [
        { label: "App ID", value: String(installation.app_id) },
        { label: "Installation ID", value: String(installation.installation_id) },
        { label: "API", value: installation.api_base_url },
        { label: "Audience OIDC", value: installation.oidc_audience },
        { label: "Projets liés", value: String(installation.linked_projects_count) },
        { label: "Webhook HMAC", value: installation.has_webhook_secret ? "Configuré" : "Absent" },
        { label: "Scan serveur", value: installation.server_scan_enabled ? "Actif" : "Inactif" },
        ...integrationHealthDetails(health),
      ],
    };
  });
  const activeInstallation =
    installations.find((inst) => inst.id === selectedInstallationId) ?? installations[0] ?? null;

  const linksQuery = useQuery({
    queryKey: ["github-links", organization.slug, activeInstallation?.id],
    queryFn: () => api.listGitHubInstallationLinks(organization.slug, activeInstallation!.id),
    enabled: Boolean(activeInstallation),
  });

  function resetForm() {
    setFormVersion((version) => version + 1);
    setEditorOpen(false);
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
    setServerScanEnabled(false);
    setFormFeedback(null);
  }

  function openCreateForm() {
    resetForm();
    setEditorOpen(true);
  }

  function startEdit(inst: GitHubInstallationResponse) {
    setFormVersion((version) => version + 1);
    setEditorOpen(true);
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
    setServerScanEnabled(inst.server_scan_enabled);
    setFormFeedback(null);
  }

  const saveMutation = useMutation({
    mutationFn: async () => {
      const parsedAppId = parsePositiveId(appId);
      const parsedInstId = parsePositiveId(installationId);
      if (parsedAppId === null) {
        throw new Error("App ID doit être un entier positif.");
      }
      if (parsedInstId === null) {
        throw new Error("Installation ID doit être un entier positif.");
      }

      const parsedOwnerId = parsePositiveId(oidcAllowedOwnerId);
      if (oidcAllowedOwnerId.trim() && parsedOwnerId === null) {
        throw new Error("OIDC Owner ID doit être un entier positif.");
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
          server_scan_enabled: serverScanEnabled,
          verify_connection: true,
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
        server_scan_enabled: serverScanEnabled,
        verify_connection: true,
      });
    },
    onSuccess: (saved) => {
      const wasEdit = Boolean(editingId);
      setSelectedInstallationId(saved.id);
      resetForm();
      setFormFeedback({
        kind: "ok",
        text: wasEdit
          ? `Installation « ${saved.name} » vérifiée et mise à jour.`
          : `Installation « ${saved.name} » vérifiée et enregistrée (clé privée chiffrée AEAD).`,
      });
      void queryClient.invalidateQueries({ queryKey: ["github-installations", organization.slug] });
      void queryClient.invalidateQueries({ queryKey: ["integration-health", organization.slug] });
    },
    onError: (err) => {
      setFormFeedback({
        kind: "err",
        text: err instanceof Error
          ? err.message
          : "Erreur lors de l'enregistrement de la GitHub App.",
      });
    },
  });

  const deleteMutation = useMutation({
    mutationFn: (id: string) => api.deleteGitHubInstallation(organization.slug, id),
    onSuccess: (_, deletedId) => {
      setInstallationToDelete(null);
      if (selectedInstallationId === deletedId) {
        setSelectedInstallationId(null);
      }
      if (editingId === deletedId) {
        resetForm();
      }
      void queryClient.invalidateQueries({ queryKey: ["github-installations", organization.slug] });
      void queryClient.invalidateQueries({ queryKey: ["integration-health", organization.slug] });
    },
    onError: (err) => {
      setInstallationToDelete(null);
      setFormFeedback({
        kind: "err",
        text:
          err instanceof ApiClientError
            ? err.message
            : "Erreur lors de la suppression de l'installation GitHub.",
      });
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
      <ScmSourceModeSelector
        provider="github"
        mode={sourceMode}
        onModeChange={setSourceMode}
      />
      {sourceMode === "public" ? (
        <PublicScmProviderPanel me={me} organization={organization} provider="github" />
      ) : (
        <>
      {isAdmin && (
        <AdminWizardModal
          key={formVersion}
          open={editorOpen}
          onClose={resetForm}
          modalTestId="github-editor-modal"
          focusOnMount={formVersion > 0}
          submitTestId="gh-save-installation-btn"
          title={editingId ? "Modifier la GitHub App" : "Configurer une intégration GitHub"}
          saveLabel="Enregistrer"
          savingLabel="Vérification…"
          saving={saveMutation.isPending}
          onSave={() => {
            setFormFeedback(null);
            saveMutation.mutate();
          }}
          onCancel={resetForm}
          feedback={formFeedback}
          steps={[
            {
              label: "Instance",
              heading: "Identifier l’instance",
              help: "Choisissez un nom qui distingue cette installation dans la liste, sur GitHub.com ou GitHub Enterprise Server.",
              fields: (
                <>
                  <label className="cc-wizard-field">
                    <span>Nom d’affichage</span>
                    <input
                      className="cc-input"
                      data-testid="gh-name-input"
                      value={name}
                      onChange={(e) => setName(e.target.value)}
                      required
                    />
                  </label>
                  <div className="cc-wizard-field">
                    <label htmlFor="gh-api-base-url">URL de l’API GitHub</label>
                    <input
                      id="gh-api-base-url"
                      type="url"
                      className="cc-input font-mono"
                      data-testid="gh-api-base-url-input"
                      aria-describedby="gh-api-base-url-hint"
                      value={apiBaseUrl}
                      onChange={(e) => setApiBaseUrl(e.target.value)}
                      required
                    />
                    <small id="gh-api-base-url-hint" className="cc-wizard-hint">
                      Sur GitHub.com, utilisez https://api.github.com. Sur GHES, ajoutez /api/v3 à l’adresse de l’instance.
                    </small>
                  </div>
                </>
              ),
            },
            {
              label: "Accès",
              heading: "Configurer l’accès",
              help: serverScanEnabled ? (
                <>
                  L’analyse côté serveur est activée : permissions requises de la GitHub App :{" "}
                  <code className="font-mono">checks:write</code>,{" "}
                  <code className="font-mono">pull_requests:write</code>,{" "}
                  <code className="font-mono">metadata:read</code> et{" "}
                  <code className="font-mono">contents:read</code> (lecture seule du dépôt pour les
                  ScanJobs serveur).
                </>
              ) : (
                <>
                  Permissions minimales de la GitHub App :{" "}
                  <code className="font-mono">checks:write</code>,{" "}
                  <code className="font-mono">pull_requests:write</code>,{" "}
                  <code className="font-mono">metadata:read</code> (aucun accès{" "}
                  <code className="font-mono">contents</code> ni GitHub Advanced Security requis en
                  mode Push CI).
                </>
              ),
              fields: (
                <>
                  <label className="cc-wizard-field">
                    <span>App ID</span>
                    <input
                      className="cc-input font-mono"
                      data-testid="gh-app-id-input"
                      inputMode="numeric"
                      pattern={POSITIVE_ID_PATTERN}
                      title="Entier positif"
                      value={appId}
                      onChange={(e) => setAppId(e.target.value)}
                      required
                    />
                  </label>
                  <label className="cc-wizard-field">
                    <span>Installation ID</span>
                    <input
                      className="cc-input font-mono"
                      data-testid="gh-installation-id-input"
                      inputMode="numeric"
                      pattern={POSITIVE_ID_PATTERN}
                      title="Entier positif"
                      value={installationId}
                      onChange={(e) => setInstallationId(e.target.value)}
                      required
                    />
                  </label>
                  <label className="cc-wizard-field">
                    <span>Client ID (facultatif)</span>
                    <input
                      className="cc-input font-mono"
                      value={clientId}
                      onChange={(e) => setClientId(e.target.value)}
                    />
                  </label>
                  <div className="cc-wizard-field">
                    <label htmlFor="gh-private-key">Clé privée RSA (PEM)</label>
                    <textarea
                      id="gh-private-key"
                      className="cc-input font-mono"
                      data-testid="gh-private-key-input"
                      aria-describedby="gh-private-key-hint"
                      rows={4}
                      value={privateKeyPem}
                      onChange={(e) => setPrivateKeyPem(e.target.value)}
                      required={!editingId}
                      spellCheck={false}
                    />
                    <small id="gh-private-key-hint" className="cc-wizard-hint">
                      {editingId ? "Laissez vide pour conserver la clé actuelle." : "Collez la clé de la GitHub App. Elle est chiffrée à l’enregistrement."}
                    </small>
                  </div>
                  <label className="cc-wizard-check">
                    <input
                      type="checkbox"
                      data-testid="gh-server-scan-toggle"
                      checked={serverScanEnabled}
                      onChange={(e) => setServerScanEnabled(e.target.checked)}
                    />
                    Activer l’analyse côté serveur (permet les ScanJobs manuels et planifiés ; requiert{" "}
                    <code className="font-mono">contents:read</code>)
                  </label>
                </>
              ),
            },
            {
              label: "CI et options",
              heading: "Configurer la CI",
              help: "Renseignez l’émetteur OIDC de GitHub Actions. L’audience doit correspondre à celle demandée dans le workflow.",
              fields: (
                <>
                  <label className="cc-wizard-field">
                    <span>URL de l’émetteur OIDC</span>
                    <input
                      type="url"
                      className="cc-input font-mono"
                      value={oidcIssuerUrl}
                      onChange={(e) => setOidcIssuerUrl(e.target.value)}
                      required
                    />
                  </label>
                  <label className="cc-wizard-field">
                    <span>Audience OIDC (aud)</span>
                    <input
                      className="cc-input font-mono"
                      data-testid="gh-oidc-audience-input"
                      value={oidcAudience}
                      onChange={(e) => setOidcAudience(e.target.value)}
                      required
                    />
                  </label>
                  <details className="cc-wizard-advanced">
                    <summary>Options avancées : OIDC, TLS et webhooks</summary>
                    <div>
                      <label className="cc-wizard-field">
                        <span>Identifiant du propriétaire OIDC</span>
                        <input
                          className="cc-input font-mono"
                          inputMode="numeric"
                          value={oidcAllowedOwnerId}
                          onChange={(e) => setOidcAllowedOwnerId(e.target.value)}
                        />
                      </label>
                      <label className="cc-wizard-field">
                        <span>Secret du webhook</span>
                        <input
                          type="password"
                          className="cc-input font-mono"
                          data-testid="gh-webhook-secret-input"
                          placeholder={editingId ? "Laisser vide pour conserver" : "X-Hub-Signature-256"}
                          value={webhookSecret}
                          onChange={(e) => setWebhookSecret(e.target.value)}
                          autoComplete="off"
                        />
                      </label>
                      <label className="cc-wizard-field">
                        <span>CA TLS privée (PEM)</span>
                        <textarea
                          className="cc-input font-mono"
                          rows={3}
                          placeholder="-----BEGIN CERTIFICATE-----"
                          value={customCaPem}
                          onChange={(e) => setCustomCaPem(e.target.value)}
                        />
                      </label>
                      <label className="cc-wizard-field">
                        <span>JWKS public épinglé (JSON)</span>
                        <textarea
                          className="cc-input font-mono"
                          rows={3}
                          placeholder='{"keys":[...]}'
                          value={pinnedJwksText}
                          onChange={(e) => setPinnedJwksText(e.target.value)}
                        />
                      </label>
                      <label className="cc-wizard-check">
                        <input
                          type="checkbox"
                          checked={prCommentDefault}
                          onChange={(e) => setPrCommentDefault(e.target.checked)}
                        />
                        Publier un commentaire de synthèse par défaut sur les pull requests
                      </label>
                      <label className="cc-wizard-check">
                        <input
                          type="checkbox"
                          checked={autoProvision}
                          onChange={(e) => setAutoProvision(e.target.checked)}
                        />
                        Créer automatiquement les projets au premier envoi depuis la CI
                      </label>
                    </div>
                  </details>
                </>
              ),
            },
          ]}
        />
      )}

      {!editorOpen && formFeedback && (
        <p
          className="cc-wizard-feedback"
          role={formFeedback.kind === "err" ? "alert" : "status"}
          data-testid="github-save-feedback"
        >
          {formFeedback.text}
        </p>
      )}

      <section className="cc-card" data-testid="gh-installations-list">
        <div className="cc-admin-section-header" data-testid="github-section-header">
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
            <GitBranch size={15} />
            Installations GitHub / GHES configurées ({installations.length})
          </h3>
          {isAdmin && (
            <button
              type="button"
              className="cc-btn cc-btn-primary"
              data-testid="open-github-editor"
              onClick={openCreateForm}
            >
              <Plus size={13} /> Configurer une intégration GitHub
            </button>
          )}
        </div>
        <AdminListWithDetails
          listLabel="Installations GitHub / GHES"
          items={cardItems}
          emptyMessage="Aucune GitHub App configurée pour cette Organization."
          renderActions={(item) => {
            const installation = installations.find(({ id }) => id === item.id);
            if (!installation) return null;
            return (
              <>
                <button
                  type="button"
                  className="cc-btn"
                  onClick={() => copyWebhook(installation)}
                  title="Copier l'URL du webhook entrant"
                >
                  <Copy size={12} />{" "}
                  {copiedWebhookId === installation.id ? "Copié !" : "Webhook URL"}
                </button>
                <button
                  type="button"
                  className="cc-btn"
                  data-testid={`open-github-projects-${installation.id}`}
                  onClick={() => {
                    setSelectedInstallationId(installation.id);
                    setImportFeedback(null);
                    setImportInstallation(installation);
                  }}
                  aria-label={`Parcourir les projets de ${installation.name}`}
                >
                  <FolderSearch size={12} /> Parcourir les projets
                </button>
                {isAdmin && (
                  <>
                    <button
                      type="button"
                      className="cc-btn"
                      onClick={() => startEdit(installation)}
                      disabled={saveMutation.isPending}
                    >
                      Modifier
                    </button>
                    <button
                      type="button"
                      className="cc-btn cc-btn-danger"
                      onClick={() => setInstallationToDelete(installation)}
                      disabled={deleteMutation.isPending || saveMutation.isPending}
                      title="Supprimer cette installation GitHub"
                      aria-label={`Supprimer ${installation.name}`}
                    >
                      <Trash2 size={12} /> Supprimé
                    </button>
                  </>
                )}
              </>
            );
          }}
        />
      </section>

      {importFeedback && (
        <p className="cc-wizard-feedback" role="status" data-testid="github-import-feedback">
          {importFeedback}
        </p>
      )}
      {importInstallation && (
        <GitHubProjectImportModal
          organization={organization}
          installation={importInstallation}
          onClose={() => setImportInstallation(null)}
          onImported={setImportFeedback}
        />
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

      <ConfirmDialog
        open={Boolean(installationToDelete)}
        title="Supprimer l’installation GitHub ?"
        description={
          installationToDelete ? (
            <>
              L’installation <strong>{installationToDelete.name}</strong> (App #
              <code className="font-mono">{installationToDelete.app_id}</code>) ainsi que sa clé
              privée RSA et son secret webhook chiffrés seront supprimés. Les retours Check Runs et
              PR associés s’arrêteront.
            </>
          ) : null
        }
        confirmLabel="Supprimer"
        pendingLabel="Suppression…"
        pending={deleteMutation.isPending}
        onCancel={() => setInstallationToDelete(null)}
        onConfirm={() => {
          if (installationToDelete) deleteMutation.mutate(installationToDelete.id);
        }}
      />
        </>
      )}
    </div>
  );
}
