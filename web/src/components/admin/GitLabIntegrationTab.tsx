import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";

import { api, ApiClientError } from "../../api/client";
import type { AdminTabProps } from "../../extensions/registry";
import type {
  CreateGitLabConnectionRequest,
  GitLabAuthKind,
  GitLabConnectionResponse,
  GitLabProjectLinkResponse,
  UpdateGitLabConnectionRequest,
} from "../../types/domain";
import { effectiveOrgRole, roleSatisfies } from "../../types/domain";
import { ConfirmDialog } from "../ConfirmDialog";
import { AdminWizardModal } from "./AdminWizardModal";
import { GitLabProjectImportModal } from "./GitLabProjectImportModal";
import {
  integrationHealthDetails,
  integrationStatus,
} from "./AdminListWithDetails";
import { IntegrationHealthBadge } from "./IntegrationHealthBadge";
import { PublicScmProviderPanel } from "./PublicScmProviderPanel";
import { PublicScmTokenSettingsDialog } from "./PublicScmTokenSettingsDialog";
import {
  ScmIntegrationWorkspace,
  type ScmWorkspaceConnection,
  type ScmWorkspaceProject,
} from "./ScmIntegrationWorkspace";
import { publicRepositoryWebUrl } from "./scmRepositoryLinks";
import { useIntegrationHealth } from "./useIntegrationHealth";

const AUTH_KIND_LABELS: Record<GitLabAuthKind, string> = {
  service_account: "Service Account (Free+)",
  project_token: "Project Access Token (PrAT)",
  group_token: "Group Access Token (GrAT)",
};

function parseCsvIntegers(raw: string): number[] | null {
  const trimmed = raw.trim();
  if (!trimmed) return [];
  const ids: number[] = [];
  for (const part of trimmed.split(",")) {
    const token = part.trim();
    if (!token) continue;
    const parsed = Number.parseInt(token, 10);
    if (!Number.isSafeInteger(parsed) || parsed <= 0) return null;
    ids.push(parsed);
  }
  return ids;
}

export function GitLabIntegrationTab({ me, organization }: AdminTabProps) {
  const queryClient = useQueryClient();
  const orgRole = effectiveOrgRole(me, organization.id);
  const isAdmin = roleSatisfies(orgRole, "admin");
  const canViewPublicScm = roleSatisfies(orgRole, "security_lead");
  const [activePane, setActivePane] = useState<"private" | "public">("private");
  const [publicScmTokenSettingsOpen, setPublicScmTokenSettingsOpen] = useState(false);
  const [publicRepositoryImportOpen, setPublicRepositoryImportOpen] = useState(false);
  const [selectedConnectionId, setSelectedConnectionId] = useState<string | null>(null);
  const projectsQuery = useQuery({
    queryKey: ["projects", organization.slug],
    queryFn: () => api.listProjects(organization.slug),
    enabled: canViewPublicScm,
  });

  // Connection create / edit state (Admin)
  const [editingId, setEditingId] = useState<string | null>(null);
  const [editorOpen, setEditorOpen] = useState(false);
  const [formVersion, setFormVersion] = useState(0);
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
  const [serverScanEnabled, setServerScanEnabled] = useState(false);
  const [connFeedback, setConnFeedback] = useState<{ kind: "ok" | "err"; text: string } | null>(
    null,
  );
  const [connToDelete, setConnToDelete] = useState<GitLabConnectionResponse | null>(null);

  const [importModalConnectionId, setImportModalConnectionId] = useState<string | null>(null);
  const [importFeedback, setImportFeedback] = useState<{ kind: "ok" | "err"; text: string } | null>(
    null,
  );

  const connectionsQuery = useQuery({
    queryKey: ["gitlab-connections", organization.slug],
    queryFn: () => api.listGitLabConnections(organization.slug),
  });
  const integrationHealth = useIntegrationHealth(organization.slug);

  const connections = connectionsQuery.data ?? [];
  const activeConnection =
    connections.find(({ id }) => id === selectedConnectionId) ?? connections[0] ?? null;
  const linkedProjectsQuery = useQuery({
    queryKey: ["gitlab-links", organization.slug, activeConnection?.id],
    queryFn: () =>
      api.listGitLabConnectionLinks(organization.slug, activeConnection!.id),
    enabled: activePane === "private" && Boolean(activeConnection),
  });
  const cardItems = connections.map((connection) => {
    const health = integrationHealth.healthById.get(connection.id);
    const status = integrationStatus(health, {
      loading: integrationHealth.isLoading,
      unavailable: integrationHealth.unavailable,
    });
    return {
      id: connection.id,
      testId: `gitlab-conn-${connection.id}`,
      selectorTestId: `gitlab-conn-select-${connection.id}`,
      name: connection.display_name,
      kind: `GitLab · ${AUTH_KIND_LABELS[connection.auth_kind]}`,
      subtitle: connection.base_url,
      summary: `${connection.linked_projects_count} projet(s) lié(s) · ${
        connection.server_scan_enabled ? "Analyse serveur" : "Push / CI"
      }`,
      statusLabel: status.label,
      statusTone: status.tone,
      statusContent: (
        <IntegrationHealthBadge
          health={health}
          loading={integrationHealth.isLoading}
          unavailable={integrationHealth.unavailable}
          testId={`gitlab-health-${connection.id}`}
        />
      ),
      badges: (
        <>
          {connection.has_webhook_secret && (
            <span className="cc-chip" style={{ fontSize: 10.5 }}>
              Webhook HMAC/Token actif
            </span>
          )}
          {connection.has_extra_ca_pem && (
            <span className="cc-chip" style={{ fontSize: 10.5 }}>
              CA TLS privée
            </span>
          )}
          {connection.has_pinned_jwks && (
            <span className="cc-chip" style={{ fontSize: 10.5 }}>
              JWKS hors-ligne épinglé
            </span>
          )}
          {connection.auto_provision_enabled && (
            <span className="cc-chip" style={{ fontSize: 10.5 }}>
              Auto-provisioning CI actif
            </span>
          )}
          {connection.server_scan_enabled && (
            <span
              className="cc-chip"
              data-testid={`gitlab-server-scan-badge-${connection.id}`}
              style={{
                fontSize: 10.5,
                background: "var(--pil-sast-bg)",
                color: "var(--pil-sast-fg)",
              }}
            >
              Analyse serveur active
            </span>
          )}
          <span className="cc-chip" style={{ fontSize: 10.5 }}>
            Commentaire de synthèse MR par défaut :{" "}
            {connection.mr_note_enabled_default ? "actif" : "inactif"}
          </span>
        </>
      ),
      details: [
        { label: "URL", value: connection.base_url },
        { label: "Authentification", value: AUTH_KIND_LABELS[connection.auth_kind] },
        { label: "Projets liés", value: String(connection.linked_projects_count) },
        { label: "Issuer OIDC", value: connection.oidc_issuer_url },
        { label: "Audience OIDC", value: connection.oidc_audience },
        { label: "Secret webhook", value: connection.has_webhook_secret ? "Configuré" : "Absent" },
        { label: "Scan serveur", value: connection.server_scan_enabled ? "Actif" : "Inactif" },
        { label: "Notes MR", value: connection.mr_note_enabled_default ? "Actives par défaut" : "Inactives par défaut" },
        ...integrationHealthDetails(health),
      ],
    };
  });
  const importModalConnection =
    connections.find((connection) => connection.id === importModalConnectionId) ?? null;
  const workspaceConnections: ScmWorkspaceConnection[] = connections.map(
    (connection, index) => {
      const item = cardItems[index];
      return {
        id: connection.id,
        name: connection.display_name,
        kind: item?.kind ?? `GitLab · ${AUTH_KIND_LABELS[connection.auth_kind]}`,
        hostUrl: connection.base_url,
        linkedProjectsCount: connection.linked_projects_count,
        statusLabel: item?.statusLabel ?? "En attente",
        statusTone: item?.statusTone ?? "unknown",
        statusContent: item?.statusContent,
        serverScanEnabled: connection.server_scan_enabled,
        hasWebhookSecret: connection.has_webhook_secret,
        hasCustomCa: connection.has_extra_ca_pem,
        hasPinnedJwks: connection.has_pinned_jwks,
        autoProvisionEnabled: connection.auto_provision_enabled,
        details: item?.details ?? [],
        onBrowseProjects: () => {
          setImportFeedback(null);
          setImportModalConnectionId(connection.id);
        },
        onEdit: isAdmin ? () => startEdit(connection) : undefined,
        onDelete: isAdmin ? () => setConnToDelete(connection) : undefined,
      };
    },
  );
  const workspaceLinkedProjects: ScmWorkspaceProject[] = (
    linkedProjectsQuery.data ?? []
  ).map((link: GitLabProjectLinkResponse) => ({
    projectId: link.project_id,
    projectName: link.project_name,
    projectSlug: link.project_slug,
    defaultBranch: link.default_branch,
    repositoryFullName: link.path_with_namespace,
    repositoryUrl: link.web_url,
    openAlertsCount:
      projectsQuery.data?.find((project) => project.slug === link.project_slug)
        ?.open_alerts_count ?? null,
    mrNoteEnabled: link.mr_note_enabled,
    effectiveMrNoteEnabled: link.effective_mr_note_enabled,
  }));
  const workspacePublicProjects = (projectsQuery.data ?? [])
    .filter((project) => project.is_public_scm && project.scm_provider === "gitlab")
    .map((project) => ({
      projectId: project.id,
      projectName: project.name,
      projectSlug: project.slug,
      defaultBranch: project.default_branch,
      repositoryFullName: project.scm_repo_full_name ?? project.slug,
      repositoryUrl: project.scm_repo_full_name
        ? publicRepositoryWebUrl("gitlab", project.scm_repo_full_name)
        : null,
      openAlertsCount: project.open_alerts_count ?? null,
    }));

  function resetForm() {
    setFormVersion((version) => version + 1);
    setEditorOpen(false);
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
    setServerScanEnabled(false);
    setConnFeedback(null);
  }

  function openCreateForm() {
    resetForm();
    setEditorOpen(true);
  }

  function startEdit(conn: GitLabConnectionResponse) {
    setFormVersion((version) => version + 1);
    setEditorOpen(true);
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
    setServerScanEnabled(conn.server_scan_enabled);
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
          server_scan_enabled: serverScanEnabled,
          verify_connection: true,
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
        server_scan_enabled: serverScanEnabled,
        verify_connection: true,
      };
      return api.createGitLabConnection(organization.slug, createPayload);
    },
    onSuccess: (saved) => {
      const wasEdit = Boolean(editingId);
      resetForm();
      setConnFeedback({
        kind: "ok",
        text: wasEdit
          ? `Connexion « ${saved.display_name} » vérifiée et mise à jour.`
          : `Connexion « ${saved.display_name} » vérifiée et créée (chiffrée AEAD).`,
      });
      void queryClient.invalidateQueries({ queryKey: ["gitlab-connections", organization.slug] });
      void queryClient.invalidateQueries({ queryKey: ["integration-health", organization.slug] });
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
      setConnToDelete(null);
      if (editingId === id) resetForm();
      if (importModalConnectionId === id) setImportModalConnectionId(null);
      setConnFeedback({ kind: "ok", text: "Connexion GitLab et secrets associés supprimés." });
      void queryClient.invalidateQueries({ queryKey: ["gitlab-connections", organization.slug] });
      void queryClient.invalidateQueries({ queryKey: ["integration-health", organization.slug] });
    },
    onError: (err) => {
      setConnToDelete(null);
      setConnFeedback({
        kind: "err",
        text: err instanceof ApiClientError ? err.message : "Suppression impossible.",
      });
    },
  });

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 18 }} data-testid="gitlab-admin-tab">
      {isAdmin && (
        <AdminWizardModal
          key={formVersion}
          open={editorOpen}
          onClose={resetForm}
          modalTestId="gitlab-editor-modal"
          focusOnMount={formVersion > 0}
          testId="gitlab-connection-form-card"
          submitTestId="save-gitlab-connection-btn"
          title={editingId ? "Modifier la connexion GitLab" : "Configurer une intégration GitLab"}
          saveLabel="Enregistrer"
          savingLabel="Vérification…"
          saving={saveConnectionMutation.isPending}
          onSave={() => {
            setConnFeedback(null);
            saveConnectionMutation.mutate();
          }}
          onCancel={resetForm}
          feedback={connFeedback}
          steps={[
            {
              label: "Instance",
              heading: "Identifier l’instance",
              help: "Choisissez un nom qui distingue cette instance dans la liste des connexions.",
              fields: (
                <>
                  <label className="cc-wizard-field">
                    <span>Nom d’affichage</span>
                    <input
                      className="cc-input"
                      data-testid="gitlab-display-name-input"
                      placeholder="GitLab Production"
                      value={displayName}
                      onChange={(e) => setDisplayName(e.target.value)}
                      required
                    />
                  </label>
                  <div className="cc-wizard-field">
                    <label htmlFor="gitlab-base-url">URL de base GitLab</label>
                    <input
                      id="gitlab-base-url"
                      type="url"
                      className="cc-input font-mono"
                      data-testid="gitlab-base-url-input"
                      aria-describedby="gitlab-base-url-hint"
                      value={baseUrl}
                      onChange={(e) => setBaseUrl(e.target.value)}
                      required
                    />
                    <small id="gitlab-base-url-hint" className="cc-wizard-hint">
                      Utilisez https://gitlab.com (SaaS) ou l’adresse de votre instance Self-Managed.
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
                  L’analyse côté serveur est activée : créez un jeton avec le scope{" "}
                  <code className="font-mono">api</code>, le scope{" "}
                  <code className="font-mono">read_repository</code> (obligatoire sur les Group et
                  Project Access Tokens pour le fetch Git HTTPS) et le rôle minimum{" "}
                  <strong>Developer</strong>.
                </>
              ) : (
                <>
                  Créez un jeton dédié (Service Account, PrAT ou GrAT) avec le scope{" "}
                  <code className="font-mono">api</code> et le rôle minimum{" "}
                  <strong>Developer</strong> (requis pour publier les Commit Statuses et les notes
                  de Merge Request ; aucun accès <code className="font-mono">read_repository</code>{" "}
                  n’est nécessaire en mode Push CI).
                </>
              ),
              fields: (
                <>
                  <label className="cc-wizard-field">
                    <span>Type d’authentification du bot</span>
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
                  <div className="cc-wizard-field">
                    <label htmlFor="gitlab-bot-token">Jeton du bot</label>
                    <input
                      id="gitlab-bot-token"
                      type="password"
                      className="cc-input font-mono"
                      data-testid="gitlab-access-token-input"
                      aria-describedby="gitlab-bot-token-hint"
                      value={accessToken}
                      onChange={(e) => setAccessToken(e.target.value)}
                      required={!editingId}
                      pattern={editingId ? undefined : String.raw`.*\S.*`}
                      autoComplete="off"
                    />
                    <small id="gitlab-bot-token-hint" className="cc-wizard-hint">
                      {editingId ? (
                        <>
                          Laissez vide pour conserver le jeton actuel. Scope requis :{" "}
                          <code className="font-mono">api</code>
                          {serverScanEnabled && (
                            <>
                              {" "}
                              + <code className="font-mono">read_repository</code>
                            </>
                          )}{" "}
                          (rôle <strong>Developer</strong> minimum).
                        </>
                      ) : (
                        <>
                          Scope requis : <code className="font-mono">api</code>
                          {serverScanEnabled && (
                            <>
                              {" "}
                              + <code className="font-mono">read_repository</code>
                            </>
                          )}{" "}
                          · Rôle minimum : <strong>Developer</strong> (chiffré à l’enregistrement).
                        </>
                      )}
                    </small>
                  </div>
                  <label className="cc-wizard-check">
                    <input
                      type="checkbox"
                      data-testid="gitlab-server-scan-toggle"
                      checked={serverScanEnabled}
                      onChange={(e) => setServerScanEnabled(e.target.checked)}
                    />
                    <span className="cc-wizard-check-copy">
                      Activer l’analyse côté serveur (permet les ScanJobs manuels et planifiés ;
                      requiert{" "}
                      <code className="font-mono">read_repository</code> sur les Group/Project
                      Access Tokens)
                    </span>
                  </label>
                </>
              ),
            },
            {
              label: "CI et options",
              heading: "Configurer la CI",
              help: "L’audience OIDC doit correspondre à la valeur aud déclarée dans les jetons du pipeline GitLab CI.",
              fields: (
                <>
                  <label className="cc-wizard-field">
                    <span>Audience OIDC (aud)</span>
                    <input
                      className="cc-input font-mono"
                      data-testid="gitlab-oidc-audience-input"
                      value={oidcAudience}
                      onChange={(e) => setOidcAudience(e.target.value)}
                      required
                    />
                  </label>
                  <details className="cc-wizard-advanced">
                    <summary>Options avancées : OIDC, TLS et webhooks</summary>
                    <div>
                      <label className="cc-wizard-field">
                        <span>URL de l’émetteur OIDC</span>
                        <input
                          className="cc-input font-mono"
                          placeholder="Par défaut : URL de base GitLab"
                          value={oidcIssuerUrl}
                          onChange={(e) => setOidcIssuerUrl(e.target.value)}
                        />
                      </label>
                      <label className="cc-wizard-field">
                        <span>Secret du webhook</span>
                        <input
                          type="password"
                          className="cc-input font-mono"
                          placeholder={editingId ? "Laisser vide pour conserver" : "Standard Webhooks ou X-Gitlab-Token"}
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
                          value={extraCaPem}
                          onChange={(e) => setExtraCaPem(e.target.value)}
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
                          checked={mrNoteDefault}
                          onChange={(e) => setMrNoteDefault(e.target.checked)}
                        />
                        Publier un commentaire de synthèse par défaut sur les merge requests
                      </label>
                      <label className="cc-wizard-check">
                        <input
                          type="checkbox"
                          checked={autoProvision}
                          onChange={(e) => setAutoProvision(e.target.checked)}
                        />
                        Créer automatiquement les projets au premier envoi depuis la CI
                      </label>
                      <label className="cc-wizard-field">
                        <span>Identifiants de namespaces autorisés</span>
                        <input
                          className="cc-input font-mono"
                          placeholder="700, 701 (vide : tous)"
                          value={allowedNamespacesCsv}
                          onChange={(e) => setAllowedNamespacesCsv(e.target.value)}
                        />
                      </label>
                    </div>
                  </details>
                </>
              ),
            },
          ]}
        />
      )}
      {!editorOpen && connFeedback && (
        <p
          className="cc-wizard-feedback"
          role={connFeedback.kind === "err" ? "alert" : "status"}
          data-testid="gitlab-save-feedback"
        >
          {connFeedback.text}
        </p>
      )}
      <ScmIntegrationWorkspace
        provider="gitlab"
        providerName="GitLab"
        publicHost="GitLab.com"
        privateSubtitle="GitLab / Self-Managed"
        organizationSlug={organization.slug}
        isAdmin={isAdmin}
        canViewPublicScm={canViewPublicScm}
        activePane={activePane}
        onChangePane={setActivePane}
        integrations={workspaceConnections}
        integrationsLoading={connectionsQuery.isPending}
        integrationsError={connectionsQuery.isError}
        selectedIntegrationId={activeConnection?.id ?? null}
        onSelectIntegration={setSelectedConnectionId}
        onCreateIntegration={isAdmin ? openCreateForm : undefined}
        onImportPublicRepository={
          canViewPublicScm ? () => setPublicRepositoryImportOpen(true) : undefined
        }
        onOpenTokenSettings={() => setPublicScmTokenSettingsOpen(true)}
        linkedProjects={workspaceLinkedProjects}
        linkedProjectsLoading={linkedProjectsQuery.isLoading}
        linkedProjectsError={linkedProjectsQuery.isError}
        publicContent={
          <PublicScmProviderPanel
            me={me}
            organization={organization}
            provider="gitlab"
            importOpen={publicRepositoryImportOpen}
            onCloseImport={() => setPublicRepositoryImportOpen(false)}
          />
        }
        publicProjects={workspacePublicProjects}
        publicProjectsLoading={projectsQuery.isLoading}
        publicProjectsError={projectsQuery.isError}
      />
      {importFeedback && (
        <p
          role={importFeedback.kind === "err" ? "alert" : "status"}
          data-testid="gitlab-import-feedback"
          style={{
            margin: 0,
            fontSize: 12,
            color: importFeedback.kind === "ok" ? "#34d399" : "#f87171",
          }}
        >
          {importFeedback.text}
        </p>
      )}

      {importModalConnection && (
        <GitLabProjectImportModal
          organization={organization}
          connection={importModalConnection}
          onClose={() => setImportModalConnectionId(null)}
          onImported={(message) => {
            setImportFeedback({ kind: "ok", text: message });
          }}
        />
      )}

      <ConfirmDialog
        open={Boolean(connToDelete)}
        title="Supprimer la connexion GitLab ?"
        description={
          connToDelete ? (
            <>
              La connexion <strong>{connToDelete.display_name}</strong> (
              <code className="font-mono">{connToDelete.base_url}</code>) ainsi que ses jetons et
              secrets chiffrés seront supprimés. Les retours CI et l’import guidé liés à cette
              instance s’arrêteront.
            </>
          ) : null
        }
        confirmLabel="Supprimer"
        pendingLabel="Suppression…"
        pending={deleteConnectionMutation.isPending}
        onCancel={() => setConnToDelete(null)}
        onConfirm={() => {
          if (connToDelete) deleteConnectionMutation.mutate(connToDelete.id);
        }}
      />
      <PublicScmTokenSettingsDialog
        organization={organization}
        provider="gitlab"
        open={publicScmTokenSettingsOpen}
        onClose={() => setPublicScmTokenSettingsOpen(false)}
      />
    </div>
  );
}
