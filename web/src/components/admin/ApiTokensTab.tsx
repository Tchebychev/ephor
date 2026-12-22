import { useEffect, useMemo, useRef, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Check, Copy, Plus, ShieldOff, X } from "lucide-react";

import { api, ApiClientError } from "../../api/client";
import type { AdminTabProps } from "../../extensions/registry";
import type {
  ApiTokenPermission,
  ApiTokenScope,
  ApiTokenSummary,
  CreatedApiTokenResponse,
} from "../../types/domain";
import {
  effectiveOrgRole,
  effectiveProjectRole,
  formatTimestamp,
  highestRoleInOrg,
  roleSatisfies,
} from "../../types/domain";
import { ConfirmDialog } from "../ConfirmDialog";
import { AdminWizardModal } from "./AdminWizardModal";
import {
  AdminListWithDetails,
  type AdminListItem,
} from "./AdminListWithDetails";
import { TokenProjectPicker } from "./TokenProjectPicker";

interface PermissionOption {
  id: ApiTokenPermission;
  label: string;
  chipLabel: string;
  description: string;
}

const PERMISSION_OPTIONS: readonly PermissionOption[] = [
  {
    id: "scans:write",
    label: "Envoyer des scans",
    chipLabel: "Envoi scans",
    description: "Importer des rapports SAST, SCA et Secrets depuis la CI ou la CLI (POST /scans).",
  },
  {
    id: "scans:read",
    label: "Suivre le statut des scans",
    chipLabel: "Suivi scans",
    description: "Consulter l’avancement et le verdict d’un scan (GET /scans/{id}).",
  },
  {
    id: "alerts:read",
    label: "Lire les alertes",
    chipLabel: "Lecture alertes",
    description: "Consulter les alertes et leur détail en lecture seule (sans triage ni commentaire).",
  },
];

const PERMISSION_CHIP_LABELS: Record<ApiTokenPermission, string> = {
  "scans:write": "Envoi scans",
  "scans:read": "Suivi scans",
  "alerts:read": "Lecture alertes",
};

const SCOPE_LABELS: Record<ApiTokenScope, string> = {
  organization: "Organisation",
  project: "Projet",
  user: "Personnel",
};

const SCOPE_PREFIX_TAGS: Record<ApiTokenScope, string> = {
  organization: "ephor_org_",
  project: "ephor_proj_",
  user: "ephor_user_",
};

export function ApiTokensTab({ me, organization }: AdminTabProps) {
  const queryClient = useQueryClient();
  const orgRole = effectiveOrgRole(me, organization.id);
  const highestRole = highestRoleInOrg(me, organization);
  const isOrgAdmin = roleSatisfies(orgRole, "admin");
  const canCreateProjectToken =
    isOrgAdmin ||
    roleSatisfies(orgRole, "security_lead") ||
    me.project_roles.some(
      (grant) =>
        grant.organization_slug === organization.slug && roleSatisfies(grant.role, "security_lead"),
    );

  const defaultScope: ApiTokenScope = isOrgAdmin
    ? "organization"
    : canCreateProjectToken
      ? "project"
      : "user";
  const defaultPermissions: ApiTokenPermission[] = roleSatisfies(highestRole, "developer")
    ? ["scans:write", "scans:read"]
    : ["scans:read", "alerts:read"];

  const [formVersion, setFormVersion] = useState(0);
  const [createWizardOpen, setCreateWizardOpen] = useState(false);
  const [name, setName] = useState("");
  const [scope, setScope] = useState<ApiTokenScope>(defaultScope);
  const [projectSlug, setProjectSlug] = useState("");
  const [permissions, setPermissions] = useState<ApiTokenPermission[]>(defaultPermissions);
  const [expiresDate, setExpiresDate] = useState("");
  const [formError, setFormError] = useState<string | null>(null);
  const [revokeError, setRevokeError] = useState<string | null>(null);
  const [tokenToRevoke, setTokenToRevoke] = useState<ApiTokenSummary | null>(null);
  const [createdBanner, setCreatedBanner] = useState<CreatedApiTokenResponse | null>(null);
  const [showRevokedTokens, setShowRevokedTokens] = useState(false);
  const [copied, setCopied] = useState(false);

  const bannerHeadingRef = useRef<HTMLHeadingElement>(null);
  const projectSearchRef = useRef<HTMLInputElement>(null);
  const firstPermRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    if (createdBanner) bannerHeadingRef.current?.focus();
  }, [createdBanner]);

  const tokensQuery = useQuery({
    queryKey: ["api-tokens", organization.slug, showRevokedTokens],
    queryFn: () => api.listApiTokens(organization.slug, showRevokedTokens),
  });

  const projectsQuery = useQuery({
    queryKey: ["projects", organization.slug],
    queryFn: () => api.listProjects(organization.slug),
    enabled: canCreateProjectToken,
  });

  const projects = projectsQuery.data ?? [];
  const eligibleProjects = useMemo(
    () =>
      projects.filter((project) =>
        roleSatisfies(effectiveProjectRole(me, organization.id, project.id), "security_lead"),
      ),
    [me, organization.id, projects],
  );

  const createMutation = useMutation({
    mutationFn: () =>
      api.createApiToken(organization.slug, {
        name: name.trim(),
        scope,
        project_slug: scope === "project" ? projectSlug : null,
        permissions,
        expires_at: expiresDate ? `${expiresDate}T23:59:59Z` : null,
      }),
    onSuccess: (created) => {
      setCreatedBanner(created);
      setCopied(false);
      setName("");
      setScope(defaultScope);
      setProjectSlug("");
      setPermissions(defaultPermissions);
      setExpiresDate("");
      setFormError(null);
      setFormVersion((version) => version + 1);
      setCreateWizardOpen(false);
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
    onMutate: () => setRevokeError(null),
    onSuccess: () => {
      setTokenToRevoke(null);
      void queryClient.invalidateQueries({ queryKey: ["api-tokens", organization.slug] });
    },
    onError: (err) => {
      setTokenToRevoke(null);
      setRevokeError(
        err instanceof ApiClientError ? err.message : "Impossible de révoquer ce jeton.",
      );
    },
  });

  function togglePermission(perm: ApiTokenPermission) {
    setFormError(null);
    setPermissions((prev) =>
      prev.includes(perm) ? prev.filter((item) => item !== perm) : [...prev, perm],
    );
  }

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
  const cardItems: AdminListItem[] = tokens.map((token) => {
    const isRevoked = Boolean(token.revoked_at);
    const isExpired =
      !isRevoked && Boolean(token.expires_at) && new Date(token.expires_at!).getTime() <= Date.now();
    const targetDetail =
      token.scope === "project"
        ? token.project_slug ??
          projects.find((project) => project.id === token.project_id)?.slug ??
          "Projet"
        : token.scope === "user"
          ? token.owner_user_id === me.user.id
            ? "Votre compte"
            : (token.owner_email ?? "Compte utilisateur")
          : "Toute l’organisation";
    return {
      id: token.id,
      testId: `token-row-${token.token_prefix}`,
      selectorTestId: `token-select-${token.token_prefix}`,
      name: token.name,
      kind: `Jeton API · ${SCOPE_LABELS[token.scope]}`,
      subtitle: targetDetail,
      summary: token.permissions.map((permission) => PERMISSION_CHIP_LABELS[permission]).join(" · "),
      statusLabel: isRevoked ? "Révoqué" : isExpired ? "Expiré" : "Actif",
      statusTone: isRevoked ? "error" : isExpired ? "warning" : "good",
      details: [
        { label: "Périmètre", value: targetDetail },
        { label: "Permissions", value: token.permissions.map((permission) => PERMISSION_CHIP_LABELS[permission]).join(", ") },
        { label: "Préfixe", value: `${SCOPE_PREFIX_TAGS[token.scope]}${token.token_prefix}…` },
        { label: "Créé", value: formatTimestamp(token.created_at) },
        { label: "Dernière utilisation", value: formatTimestamp(token.last_used_at) },
        { label: "Expiration", value: formatTimestamp(token.expires_at) },
      ],
    };
  });
  const scopeOptions: { value: ApiTokenScope; label: string; description: string }[] = [];
  if (isOrgAdmin) {
    scopeOptions.push({
      value: "organization",
      label: "Organisation",
      description: "Couvre tous les projets actuels et futurs de l’organisation (ephor_org_).",
    });
  }
  if (canCreateProjectToken) {
    scopeOptions.push({
      value: "project",
      label: "Projet",
      description: "Limité à un seul projet de l’organisation (ephor_proj_).",
    });
  }
  scopeOptions.push({
    value: "user",
    label: "Personnel",
    description:
      "Lié à votre compte dans cette organisation ; ses droits suivent les vôtres en temps réel (ephor_user_).",
  });

  const tomorrowIso = useMemo(() => {
    const d = new Date();
    d.setDate(d.getDate() + 1);
    return d.toISOString().slice(0, 10);
  }, []);

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 18 }} data-testid="api-tokens-tab">
      {/* One-time secret reveal banner */}
      {createdBanner && (
        <section
          data-testid="one-time-token-banner"
          aria-labelledby="one-time-token-heading"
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
          <div
            style={{
              display: "flex",
              justifyContent: "space-between",
              alignItems: "center",
              gap: 8,
            }}
          >
            <h2
              id="one-time-token-heading"
              ref={bannerHeadingRef}
              tabIndex={-1}
              style={{ margin: 0, fontSize: 13.5, fontWeight: 600, color: "var(--text-strong)" }}
            >
              Jeton API créé : {createdBanner.token.name} — affiché 1 seule fois
            </h2>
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
            Copiez ce jeton maintenant : seul son hash SHA-256 est conservé côté serveur, il ne
            pourra plus jamais être affiché après fermeture de cette bannière.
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

      <AdminWizardModal
        key={formVersion}
        open={createWizardOpen}
        onClose={() => setCreateWizardOpen(false)}
        modalTestId="token-create-modal"
        testId="token-create-wizard"
        submitTestId="create-token-btn"
        title="Créer un jeton API"
        saveLabel="Générer le jeton"
        saving={createMutation.isPending}
        onCancel={() => setCreateWizardOpen(false)}
        onSave={() => {
          if (permissions.length === 0) {
            setFormError("Sélectionnez au moins une permission pour ce jeton.");
            firstPermRef.current?.focus();
            return;
          }
          setFormError(null);
          createMutation.mutate();
        }}
        feedback={formError ? { kind: "err", text: formError } : null}
        steps={[
          {
            label: "Périmètre",
            heading: "Choisir le périmètre du jeton",
            help: "Organisation couvre tous les projets actuels et futurs. Projet limite le jeton à un seul dépôt. Personnel reprend vos droits en temps réel dans cette organisation.",
            validate: () => {
              if (scope === "project" && !projectSlug) {
                setFormError("Sélectionnez un projet cible avant de continuer.");
                projectSearchRef.current?.focus();
                return false;
              }
              setFormError(null);
              return true;
            },
            fields: (
              <>
                <label className="cc-wizard-field">
                  <span>Nom du jeton</span>
                  <input
                    className="cc-input"
                    data-testid="token-name-input"
                    placeholder="ci-payments-api ou cli-local"
                    value={name}
                    onChange={(event) => {
                      setName(event.target.value);
                      if (formError) setFormError(null);
                    }}
                    required
                  />
                </label>

                <fieldset className="cc-wizard-scope-group" data-testid="token-scope-group">
                  <legend>Périmètre du jeton</legend>
                  <div className="cc-wizard-scope-grid">
                    {scopeOptions.map((option) => {
                      const selected = scope === option.value;
                      return (
                        <label
                          key={option.value}
                          className={`cc-wizard-scope-card${selected ? " is-selected" : ""}`}
                        >
                          <input
                            type="radio"
                            name="token-scope"
                            value={option.value}
                            data-testid={`token-scope-${option.value}`}
                            checked={selected}
                            onChange={() => {
                              setScope(option.value);
                              setFormError(null);
                            }}
                          />
                          <span>
                            <strong>{option.label}</strong>
                            <small className="cc-wizard-hint">{option.description}</small>
                          </span>
                        </label>
                      );
                    })}
                  </div>
                </fieldset>

                {scope === "project" && (
                  <TokenProjectPicker
                    projects={eligibleProjects}
                    selectedSlug={projectSlug}
                    onSelect={(slug) => {
                      setProjectSlug(slug);
                      if (formError) setFormError(null);
                    }}
                    disabled={createMutation.isPending}
                    loading={projectsQuery.isLoading}
                    searchInputRef={projectSearchRef}
                  />
                )}
              </>
            ),
          },
          {
            label: "Permissions et expiration",
            heading: "Définir les permissions et l’expiration",
            help:
              scope === "user"
                ? "Un jeton personnel ne dépasse jamais vos droits actuels : l’envoi de scans exige au moins le rôle Developer sur le projet cible, la lecture au moins Viewer."
                : "Accordez uniquement les actions nécessaires. Le jeton ne donne aucun droit de triage, de commentaire ou d’administration.",
            fields: (
              <>
                <fieldset className="cc-wizard-events" aria-describedby="token-permissions-hint">
                  <legend>Permissions accordées</legend>
                  <p id="token-permissions-hint" className="cc-wizard-hint">
                    Sélectionnez au moins une permission.
                  </p>
                  <div className="cc-wizard-perm-list">
                    {PERMISSION_OPTIONS.map((perm, idx) => (
                      <label key={perm.id} className="cc-wizard-check cc-wizard-perm-item">
                        <input
                          ref={idx === 0 ? firstPermRef : undefined}
                          type="checkbox"
                          data-testid={`token-perm-${perm.id}`}
                          checked={permissions.includes(perm.id)}
                          onChange={() => togglePermission(perm.id)}
                        />
                        <span>
                          <strong>{perm.label}</strong>{" "}
                          <code className="font-mono cc-wizard-hint">({perm.id})</code>
                          <small className="cc-wizard-hint" style={{ display: "block" }}>
                            {perm.description}
                          </small>
                        </span>
                      </label>
                    ))}
                  </div>
                </fieldset>

                <div className="cc-wizard-field">
                  <label htmlFor="token-expires-date">Date d’expiration (facultatif)</label>
                  <input
                    id="token-expires-date"
                    type="date"
                    min={tomorrowIso}
                    className="cc-input"
                    data-testid="token-expires-input"
                    aria-describedby="token-expires-hint"
                    value={expiresDate}
                    onChange={(event) => setExpiresDate(event.target.value)}
                  />
                  <small id="token-expires-hint" className="cc-wizard-hint">
                    Laissez vide pour un jeton actif jusqu’à révocation manuelle.
                  </small>
                </div>
              </>
            ),
          },
        ]}
      />

      {/* Token Table */}
      <section className="cc-card" data-testid="tokens-table-card">
        <div className="cc-admin-section-header" data-testid="tokens-section-header">
          <h3 style={{ margin: 0, fontSize: 14, color: "var(--text-strong)" }}>
            {showRevokedTokens
              ? `Jetons révoqués (${tokens.length})`
              : `Jetons API (${tokens.length})`}
          </h3>
          <div className="cc-admin-section-actions">
            <button
              type="button"
              className="cc-btn"
              data-testid="toggle-revoked-tokens"
              aria-pressed={showRevokedTokens}
              onClick={() => setShowRevokedTokens((visible) => !visible)}
              style={{ padding: "5px 8px", fontSize: 11.5 }}
            >
              {showRevokedTokens ? "Afficher les jetons actifs" : "Afficher les jetons révoqués"}
            </button>
            <button
              type="button"
              className="cc-btn cc-btn-primary"
              data-testid="open-token-create-modal"
              onClick={() => {
                setFormError(null);
                setCreateWizardOpen(true);
              }}
            >
              <Plus size={13} /> Créer un jeton API
            </button>
          </div>
        </div>
        {revokeError && (
          <p className="cc-wizard-feedback" role="alert">
            {revokeError}
          </p>
        )}
        <AdminListWithDetails
          listLabel="Jetons API"
          items={cardItems}
          emptyMessage={
            showRevokedTokens
              ? "Aucun jeton révoqué à afficher."
              : "Aucun jeton API configuré."
          }
          renderActions={(item) => {
            const token = tokens.find(({ id }) => id === item.id);
            if (!token || token.revoked_at) return null;
            return (
              <button
                type="button"
                className="cc-btn cc-btn-danger"
                data-testid={`revoke-token-${token.token_prefix}`}
                disabled={revokeMutation.isPending}
                onClick={() => setTokenToRevoke(token)}
                style={{ padding: "4px 8px", fontSize: 11.5 }}
              >
                <ShieldOff size={12} /> Révoquer
              </button>
            );
          }}
        />
      </section>

      <ConfirmDialog
        open={Boolean(tokenToRevoke)}
        title="Révoquer le jeton API ?"
        description={
          tokenToRevoke ? (
            <>
              Le jeton <strong>{tokenToRevoke.name}</strong> (
              <code className="font-mono">
                {SCOPE_PREFIX_TAGS[tokenToRevoke.scope]}
                {tokenToRevoke.token_prefix}…
              </code>
              ) sera immédiatement invalidé. Les pipelines ou scripts qui l’utilisent ne pourront
              plus s’authentifier.
            </>
          ) : null
        }
        confirmLabel="Révoquer"
        pendingLabel="Révocation…"
        pending={revokeMutation.isPending}
        onCancel={() => setTokenToRevoke(null)}
        onConfirm={() => {
          if (tokenToRevoke) revokeMutation.mutate(tokenToRevoke.id);
        }}
      />
    </div>
  );
}
