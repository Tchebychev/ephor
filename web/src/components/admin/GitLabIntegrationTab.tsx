import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  CheckCircle2,
  Download,
  GitBranch,
  Pencil,
  PlugZap,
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
import { ConfirmDialog } from "../ConfirmDialog";
import { AdminWizard } from "./AdminWizard";
import {
  ConnectionCheckDetail,
  ConnectionStatusBadge,
  type ConnectionCheckState,
} from "./ConnectionStatusBadge";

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
  const [connChecks, setConnChecks] = useState<Record<string, ConnectionCheckState>>({});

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
  const [importTriggerInitialScan, setImportTriggerInitialScan] = useState(true);
  const [importFeedback, setImportFeedback] = useState<{ kind: "ok" | "err"; text: string } | null>(
    null,
  );

  const connectionsQuery = useQuery({
    queryKey: ["gitlab-connections", organization.slug],
    queryFn: () => api.listGitLabConnections(organization.slug),
  });

  const connections = connectionsQuery.data ?? [];
  const activeConn =
    (selectedConnId ? connections.find((c) => c.id === selectedConnId) : undefined) ??
    connections[0] ??
    null;
  const activeConnId = activeConn?.id ?? null;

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
    setFormVersion((version) => version + 1);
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

  function startEdit(conn: GitLabConnectionResponse) {
    setFormVersion((version) => version + 1);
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
      setSelectedConnId(saved.id);
      setConnChecks((prev) => ({
        ...prev,
        [saved.id]: {
          status: "ok",
          message: "Connexion GitLab vérifiée à l'enregistrement.",
        },
      }));
      setConnFeedback({
        kind: "ok",
        text: wasEdit
          ? `Connexion « ${saved.display_name} » vérifiée et mise à jour.`
          : `Connexion « ${saved.display_name} » vérifiée et créée (chiffrée AEAD).`,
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
      setConnToDelete(null);
      if (editingId === id) resetForm();
      if (selectedConnId === id) setSelectedConnId(null);
      setConnChecks((prev) => {
        const next = { ...prev };
        delete next[id];
        return next;
      });
      setConnFeedback({ kind: "ok", text: "Connexion GitLab et secrets associés supprimés." });
      void queryClient.invalidateQueries({ queryKey: ["gitlab-connections", organization.slug] });
    },
    onError: (err) => {
      setConnToDelete(null);
      setConnFeedback({
        kind: "err",
        text: err instanceof ApiClientError ? err.message : "Suppression impossible.",
      });
    },
  });

  const testConnectionMutation = useMutation({
    mutationFn: (conn: GitLabConnectionResponse) =>
      api.testGitLabConnection(organization.slug, conn.id),
    onMutate: (conn) => {
      setConnChecks((prev) => ({ ...prev, [conn.id]: { status: "testing" } }));
    },
    onSuccess: (res, conn) => {
      setConnChecks((prev) => ({
        ...prev,
        [conn.id]: res.ok
          ? { status: "ok", message: res.message, latencyMs: res.latency_ms }
          : { status: "error", message: res.message, latencyMs: res.latency_ms },
      }));
    },
    onError: (err, conn) => {
      setConnChecks((prev) => ({
        ...prev,
        [conn.id]: {
          status: "error",
          message:
            err instanceof ApiClientError || err instanceof Error
              ? err.message
              : "Échec du test de connexion GitLab.",
        },
      }));
    },
  });

  function resolveConnCheck(conn: GitLabConnectionResponse): ConnectionCheckState {
    const explicit = connChecks[conn.id];
    if (explicit) return explicit;
    if (conn.id === activeConnId) {
      if (remoteProjectsQuery.isFetching) return { status: "testing" };
      if (remoteProjectsQuery.isError) {
        return {
          status: "error",
          message:
            remoteProjectsQuery.error instanceof Error
              ? remoteProjectsQuery.error.message
              : "Impossible de joindre l'API GitLab.",
        };
      }
      if (remoteProjectsQuery.isSuccess) return { status: "ok" };
    }
    return { status: "untested" };
  }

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
        trigger_initial_scan: Boolean(activeConn?.server_scan_enabled && importTriggerInitialScan),
      });
    },
    onSuccess: (res) => {
      setSelectedIds({});
      const jobsCount = res.scan_job_ids?.length ?? 0;
      setImportFeedback({
        kind: "ok",
        text:
          jobsCount > 0
            ? `${res.imported.length} projet(s) GitLab importé(s) et ${jobsCount} analyse(s) initiale(s) mise(s) en file.`
            : `${res.imported.length} projet(s) GitLab importé(s) avec liaison project_id immuable.`,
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

  const configuredConnections = (
    <section className="cc-card" data-testid="gitlab-connections-list">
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
            const check = resolveConnCheck(conn);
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
                  <div style={{ display: "flex", flexDirection: "column", gap: 4, minWidth: 260, flex: 1 }}>
                    <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
                      <strong style={{ fontSize: 13.5, color: "var(--text-strong)" }}>
                        {conn.display_name}
                      </strong>
                      <ConnectionStatusBadge
                        check={check}
                        testId={`gitlab-conn-status-${conn.id}`}
                      />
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
                      {conn.server_scan_enabled && (
                        <span
                          className="cc-chip"
                          data-testid={`gitlab-server-scan-badge-${conn.id}`}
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
                        MR Note défaut: {conn.mr_note_enabled_default ? "ON" : "OFF"}
                      </span>
                    </div>
                    <ConnectionCheckDetail
                      check={check}
                      testId={`gitlab-conn-detail-${conn.id}`}
                    />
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
                          data-testid={`gitlab-test-btn-${conn.id}`}
                          onClick={() => testConnectionMutation.mutate(conn)}
                          disabled={check.status === "testing" || saveConnectionMutation.isPending}
                          title="Tester la connexion GitLab"
                        >
                          <PlugZap size={12} /> Tester
                        </button>
                        <button
                          type="button"
                          className="cc-btn"
                          onClick={() => startEdit(conn)}
                          disabled={saveConnectionMutation.isPending}
                          title="Modifier la connexion"
                        >
                          <Pencil size={12} /> Modifier
                        </button>
                        <button
                          type="button"
                          className="cc-btn"
                          onClick={() => setConnToDelete(conn)}
                          disabled={deleteConnectionMutation.isPending || saveConnectionMutation.isPending}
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
  );

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 18 }} data-testid="gitlab-admin-tab">
      {isAdmin && (
        <AdminWizard
          key={formVersion}
          focusOnMount={formVersion > 0}
          testId="gitlab-connection-form-card"
          submitTestId="save-gitlab-connection-btn"
          title={editingId ? "Modifier la connexion GitLab" : "Ajouter une connexion GitLab"}
          saveLabel="Enregistrer"
          savingLabel="Vérification…"
          saving={saveConnectionMutation.isPending}
          onSave={() => {
            setConnFeedback(null);
            saveConnectionMutation.mutate();
          }}
          onCancel={editingId ? resetForm : undefined}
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
                    Activer l’analyse côté serveur (permet les ScanJobs manuels et planifiés ; requiert{" "}
                    <code className="font-mono">read_repository</code> sur les Group/Project Access Tokens)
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
                        Publier une note de synthèse par défaut sur les merge requests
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

      {configuredConnections}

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

                <div style={{ display: "flex", alignItems: "center", gap: 12, flexWrap: "wrap" }}>
                  {activeConn?.server_scan_enabled && (
                    <label
                      style={{
                        display: "inline-flex",
                        alignItems: "center",
                        gap: 6,
                        fontSize: 12,
                      }}
                    >
                      <input
                        type="checkbox"
                        data-testid="gitlab-import-initial-scan"
                        checked={importTriggerInitialScan}
                        onChange={(e) => setImportTriggerInitialScan(e.target.checked)}
                      />
                      Lancer une analyse initiale sur la branche par défaut après l’import
                    </label>
                  )}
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
    </div>
  );
}
