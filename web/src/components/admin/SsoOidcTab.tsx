import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  Check,
  Copy,
  Edit3,
  Lock,
  PlugZap,
  Plus,
  Shield,
  Trash2,
  WifiOff,
} from "lucide-react";

import { api, ApiClientError } from "../../api/client";
import {
  oidcApi,
  type GroupMappingRule,
  type OidcProviderResponse,
} from "../../api/oidc";
import type { AdminTabProps } from "../../extensions/registry";
import type { RbacRole } from "../../types/domain";
import { roleLabel } from "../../types/domain";
import { ConfirmDialog } from "../ConfirmDialog";
import { AdminWizard } from "./AdminWizard";
import {
  ConnectionCheckDetail,
  ConnectionStatusBadge,
  type ConnectionCheckState,
} from "./ConnectionStatusBadge";
import { IntegrationHealthBadge } from "./IntegrationHealthBadge";
import { useIntegrationHealth } from "./useIntegrationHealth";

const ROLES: RbacRole[] = ["viewer", "developer", "security_lead", "admin"];

interface MappingDraft {
  idp_group: string;
  team_slug: string;
  org_role: "" | RbacRole;
}

const EMPTY_MAPPING: MappingDraft = {
  idp_group: "",
  team_slug: "",
  org_role: "",
};

function parsePinnedJwksInput(raw: string): {
  value: Record<string, unknown> | null;
  error: string | null;
} {
  const trimmed = raw.trim();
  if (!trimmed) {
    return {
      value: null,
      error: "Collez le document JSON JWKS public (ex: {\"keys\": [...]}) pour le mode hors-ligne.",
    };
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(trimmed);
  } catch {
    return { value: null, error: "JSON JWKS invalide (erreur de syntaxe)." };
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    return { value: null, error: "Le document JWKS doit être un objet JSON." };
  }
  const obj = parsed as Record<string, unknown>;
  if (!Array.isArray(obj.keys) || obj.keys.length === 0) {
    return {
      value: null,
      error: "Le document JWKS doit contenir un tableau 'keys' non vide.",
    };
  }
  const forbidden = ["d", "p", "q", "dp", "dq", "qi", "oth", "k"];
  for (const key of obj.keys) {
    if (!key || typeof key !== "object" || Array.isArray(key)) {
      return { value: null, error: "Chaque entrée de 'keys' doit être un objet JWK." };
    }
    const keyObj = key as Record<string, unknown>;
    for (const field of forbidden) {
      if (keyObj[field] !== undefined && keyObj[field] !== null) {
        return {
          value: null,
          error: `Clé privée/secrète détectée (champ '${field}') : seules les clés publiques JWKS sont autorisées.`,
        };
      }
    }
  }
  return { value: obj, error: null };
}

export function SsoOidcTab({ organization }: AdminTabProps) {
  const queryClient = useQueryClient();

  const [editingSlug, setEditingSlug] = useState<string | null>(null);
  const [formVersion, setFormVersion] = useState(0);
  const [slug, setSlug] = useState("");
  const [displayName, setDisplayName] = useState("");
  const [issuerUrl, setIssuerUrl] = useState("");
  const [clientId, setClientId] = useState("");
  const [clientSecret, setClientSecret] = useState("");
  const [clearClientSecret, setClearClientSecret] = useState(false);
  const [scopesText, setScopesText] = useState("openid profile email groups");
  const [groupsClaim, setGroupsClaim] = useState("groups");
  const [enabled, setEnabled] = useState(true);
  const [offlineJwks, setOfflineJwks] = useState(false);
  const [pinnedJwksText, setPinnedJwksText] = useState("");
  const [mappings, setMappings] = useState<MappingDraft[]>([]);
  const [formError, setFormError] = useState<string | null>(null);
  const [formNotice, setFormNotice] = useState<string | null>(null);
  const [deleteError, setDeleteError] = useState<string | null>(null);
  const [providerToDelete, setProviderToDelete] = useState<OidcProviderResponse | null>(null);
  const [copiedSlug, setCopiedSlug] = useState<string | null>(null);
  const [providerChecks, setProviderChecks] = useState<Record<string, ConnectionCheckState>>({});

  const providersQuery = useQuery({
    queryKey: ["oidc-providers", organization.slug],
    queryFn: () => oidcApi.listProviders(organization.slug),
  });
  const integrationHealth = useIntegrationHealth(organization.slug);

  const teamsQuery = useQuery({
    queryKey: ["teams", organization.slug],
    queryFn: () => api.listTeams(organization.slug),
  });

  function resetForm() {
    setFormVersion((version) => version + 1);
    setEditingSlug(null);
    setSlug("");
    setDisplayName("");
    setIssuerUrl("");
    setClientId("");
    setClientSecret("");
    setClearClientSecret(false);
    setScopesText("openid profile email groups");
    setGroupsClaim("groups");
    setEnabled(true);
    setOfflineJwks(false);
    setPinnedJwksText("");
    setMappings([]);
    setFormError(null);
    setFormNotice(null);
  }

  function startEdit(provider: OidcProviderResponse) {
    setFormVersion((version) => version + 1);
    setEditingSlug(provider.slug);
    setSlug(provider.slug);
    setDisplayName(provider.display_name);
    setIssuerUrl(provider.issuer_url);
    setClientId(provider.client_id);
    setClientSecret("");
    setClearClientSecret(false);
    setScopesText(provider.scopes.join(" "));
    setGroupsClaim(provider.groups_claim);
    setEnabled(provider.enabled);
    setOfflineJwks(provider.pinned_jwks_enabled);
    setPinnedJwksText(
      provider.pinned_jwks_json
        ? JSON.stringify(provider.pinned_jwks_json, null, 2)
        : "",
    );
    setMappings(
      provider.group_mappings.map((rule) => ({
        idp_group: rule.idp_group,
        team_slug: rule.team_slug ?? "",
        org_role: rule.org_role ?? "",
      })),
    );
    setFormError(null);
    setFormNotice(null);
  }

  function updateMapping(index: number, patch: Partial<MappingDraft>) {
    setMappings((prev) => prev.map((row, i) => (i === index ? { ...row, ...patch } : row)));
  }

  function buildValidatedMappings(): { rules: GroupMappingRule[] | null; error: string | null } {
    const rules: GroupMappingRule[] = [];
    for (const row of mappings) {
      const idpGroup = row.idp_group.trim();
      const teamSlug = row.team_slug.trim();
      const orgRole = row.org_role;
      if (!idpGroup && !teamSlug && !orgRole) {
        continue;
      }
      if (!idpGroup) {
        return {
          rules: null,
          error: "Chaque règle de mapping doit préciser un nom de groupe IdP.",
        };
      }
      if (!teamSlug && !orgRole) {
        return {
          rules: null,
          error: `Le mapping pour '${idpGroup}' doit cibler au moins une Team ou un rôle Organization.`,
        };
      }
      rules.push({
        idp_group: idpGroup,
        team_slug: teamSlug || null,
        org_role: orgRole || null,
      });
    }
    return { rules, error: null };
  }

  const saveMutation = useMutation({
    mutationFn: async () => {
      const { rules, error: mappingErr } = buildValidatedMappings();
      if (mappingErr || !rules) {
        throw new Error(mappingErr ?? "Règles de mapping invalides.");
      }

      let pinnedJwksValue: Record<string, unknown> | null = null;
      if (offlineJwks) {
        const parsed = parsePinnedJwksInput(pinnedJwksText);
        if (parsed.error || !parsed.value) {
          throw new Error(parsed.error ?? "JWKS épinglé invalide.");
        }
        pinnedJwksValue = parsed.value;
      }

      const scopes = scopesText
        .split(/[\s,]+/)
        .map((s) => s.trim())
        .filter(Boolean);

      if (editingSlug) {
        return oidcApi.updateProvider(organization.slug, editingSlug, {
          display_name: displayName.trim(),
          issuer_url: issuerUrl.trim(),
          client_id: clientId.trim(),
          client_secret: clientSecret.trim() ? clientSecret.trim() : null,
          clear_client_secret: clearClientSecret,
          scopes,
          groups_claim: groupsClaim.trim() || "groups",
          pinned_jwks_json: offlineJwks ? pinnedJwksValue : null,
          clear_pinned_jwks: !offlineJwks,
          group_mappings: rules,
          enabled,
          verify_connection: true,
        });
      }

      return oidcApi.createProvider(organization.slug, {
        slug: slug.trim(),
        display_name: displayName.trim(),
        issuer_url: issuerUrl.trim(),
        client_id: clientId.trim(),
        client_secret: clientSecret.trim() ? clientSecret.trim() : null,
        scopes,
        groups_claim: groupsClaim.trim() || "groups",
        pinned_jwks_json: offlineJwks ? pinnedJwksValue : null,
        group_mappings: rules,
        enabled,
        verify_connection: true,
      });
    },
    onSuccess: (saved) => {
      const wasEdit = Boolean(editingSlug);
      resetForm();
      setProviderChecks((prev) => ({
        ...prev,
        [saved.slug]: {
          status: "ok",
          message: "Connexion OIDC vérifiée à l'enregistrement.",
        },
      }));
      setFormNotice(
        wasEdit
          ? `Fournisseur OIDC '${saved.display_name}' vérifié et mis à jour.`
          : `Fournisseur OIDC '${saved.display_name}' vérifié et créé (client_secret chiffré en AEAD).`,
      );
      void queryClient.invalidateQueries({
        queryKey: ["oidc-providers", organization.slug],
      });
      void queryClient.invalidateQueries({ queryKey: ["integration-health", organization.slug] });
      void queryClient.invalidateQueries({ queryKey: ["auth-modes"] });
      void queryClient.invalidateQueries({ queryKey: ["public-auth-providers"] });
    },
    onError: (err) => {
      if (err instanceof ApiClientError) {
        setFormError(err.message);
      } else if (err instanceof Error) {
        setFormError(err.message);
      } else {
        setFormError("Erreur lors de l'enregistrement du fournisseur OIDC.");
      }
    },
  });

  const deleteMutation = useMutation({
    mutationFn: (providerSlug: string) =>
      oidcApi.deleteProvider(organization.slug, providerSlug),
    onMutate: () => setDeleteError(null),
    onSuccess: (_data, deletedSlug) => {
      setProviderToDelete(null);
      if (editingSlug === deletedSlug) {
        resetForm();
      }
      setProviderChecks((prev) => {
        const next = { ...prev };
        delete next[deletedSlug];
        return next;
      });
      void queryClient.invalidateQueries({
        queryKey: ["oidc-providers", organization.slug],
      });
      void queryClient.invalidateQueries({ queryKey: ["integration-health", organization.slug] });
      void queryClient.invalidateQueries({ queryKey: ["auth-modes"] });
      void queryClient.invalidateQueries({ queryKey: ["public-auth-providers"] });
    },
    onError: (err) => {
      setProviderToDelete(null);
      setDeleteError(
        err instanceof ApiClientError
          ? err.message
          : "Erreur lors de la suppression du fournisseur OIDC.",
      );
    },
  });

  const testMutation = useMutation({
    mutationFn: (provider: OidcProviderResponse) =>
      oidcApi.testProvider(organization.slug, provider.slug),
    onMutate: (provider) => {
      setProviderChecks((prev) => ({
        ...prev,
        [provider.slug]: { status: "testing" },
      }));
    },
    onSuccess: (res, provider) => {
      setProviderChecks((prev) => ({
        ...prev,
        [provider.slug]: res.ok
          ? { status: "ok", message: res.message, latencyMs: res.latency_ms }
          : { status: "error", message: res.message, latencyMs: res.latency_ms },
      }));
    },
    onError: (err, provider) => {
      setProviderChecks((prev) => ({
        ...prev,
        [provider.slug]: {
          status: "error",
          message:
            err instanceof ApiClientError || err instanceof Error
              ? err.message
              : "Échec du test du fournisseur OIDC.",
        },
      }));
    },
  });

  async function copyCallbackUrl(provider: OidcProviderResponse) {
    const fullUrl = `${window.location.origin}${provider.callback_path}`;
    try {
      await navigator.clipboard.writeText(fullUrl);
      setCopiedSlug(provider.slug);
      setTimeout(() => setCopiedSlug((cur) => (cur === provider.slug ? null : cur)), 2000);
    } catch {
      setCopiedSlug(null);
    }
  }

  const providers = providersQuery.data ?? [];
  const teams = teamsQuery.data ?? [];

  const configuredProviders = (
    <>
      <section className="cc-card">
        <div
          style={{
            display: "flex",
            justifyContent: "space-between",
            alignItems: "center",
            marginBottom: 12,
            flexWrap: "wrap",
            gap: 8,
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
                gap: 7,
              }}
            >
              <Shield size={15} />
              Fournisseurs SSO OpenID Connect (PKCE S256)
            </h3>
            <div style={{ fontSize: 12, color: "var(--text-muted)", marginTop: 2 }}>
              Identité ancrée sur (provider_id, sub) immuable — aucune auto-fusion email silencieuse.
              Les groupes IdP resynchronisent les Teams et rôles à chaque connexion.
            </div>
          </div>
          {editingSlug && (
            <button
              type="button"
              className="cc-btn"
              data-testid="oidc-new-btn"
              onClick={resetForm}
              disabled={saveMutation.isPending}
            >
              <Plus size={13} /> Nouveau fournisseur
            </button>
          )}
        </div>

        {providersQuery.isLoading ? (
          <div style={{ fontSize: 12.5, color: "var(--text-muted)" }}>
            Chargement des fournisseurs OIDC…
          </div>
        ) : providers.length === 0 ? (
          <div
            data-testid="oidc-empty-state"
            style={{
              fontSize: 12.5,
              color: "var(--text-muted)",
              padding: "12px 14px",
              borderRadius: 6,
              background: "var(--bg-surface)",
              border: "1px dashed var(--border-strong)",
            }}
          >
            Aucun fournisseur OIDC configuré pour <strong>{organization.name}</strong>. Utilisez le
            formulaire ci-dessus pour ajouter un fournisseur (Okta, Entra ID, Keycloak, Ping, Authentik…).
          </div>
        ) : (
          <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
            {providers.map((p) => {
              const fullCallback = `${window.location.origin}${p.callback_path}`;
              const check: ConnectionCheckState = providerChecks[p.slug] ?? { status: "untested" };
              return (
                <div
                  key={p.id}
                  data-testid={`oidc-provider-row-${p.slug}`}
                  style={{
                    border: "1px solid var(--border-subtle)",
                    borderRadius: 8,
                    padding: 12,
                    background: "var(--bg-surface)",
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
                      flexWrap: "wrap",
                      gap: 8,
                    }}
                  >
                    <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
                      <strong style={{ fontSize: 13.5, color: "var(--text-strong)" }}>
                        {p.display_name}
                      </strong>
                      <code className="font-mono" style={{ fontSize: 11.5, color: "var(--text-muted)" }}>
                        {p.slug}
                      </code>
                      <ConnectionStatusBadge check={check} testId={`oidc-status-${p.slug}`} />
                      {p.enabled && (
                        <IntegrationHealthBadge
                          health={integrationHealth.healthById.get(p.id)}
                          loading={integrationHealth.isLoading}
                          unavailable={integrationHealth.unavailable}
                          testId={`oidc-health-${p.id}`}
                        />
                      )}
                      <span
                        className="cc-chip"
                        style={{
                          fontSize: 11,
                          padding: "2px 7px",
                          background: p.enabled ? "var(--st-mitigated-bg)" : "var(--st-fp-bg)",
                          color: p.enabled ? "var(--st-mitigated-fg)" : "var(--st-fp-fg)",
                        }}
                      >
                        {p.enabled ? "Actif" : "Désactivé"}
                      </span>
                      {p.has_client_secret && (
                        <span
                          className="cc-chip"
                          style={{
                            fontSize: 11,
                            padding: "2px 7px",
                            display: "inline-flex",
                            alignItems: "center",
                            gap: 4,
                          }}
                        >
                          <Lock size={11} /> Secret AEAD
                        </span>
                      )}
                      {p.pinned_jwks_enabled && (
                        <span
                          className="cc-chip"
                          style={{
                            fontSize: 11,
                            padding: "2px 7px",
                            display: "inline-flex",
                            alignItems: "center",
                            gap: 4,
                            background: "var(--pil-sca-bg)",
                            color: "var(--pil-sca-fg)",
                          }}
                        >
                          <WifiOff size={11} /> JWKS épinglé (air-gapped)
                        </span>
                      )}
                    </div>

                    <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
                      <button
                        type="button"
                        className="cc-btn"
                        data-testid={`oidc-test-${p.slug}`}
                        onClick={() => testMutation.mutate(p)}
                        disabled={check.status === "testing" || saveMutation.isPending}
                      >
                        <PlugZap size={12} /> Tester
                      </button>
                      <button
                        type="button"
                        className="cc-btn"
                        data-testid={`oidc-edit-${p.slug}`}
                        onClick={() => startEdit(p)}
                        disabled={saveMutation.isPending}
                      >
                        <Edit3 size={12} /> Modifier
                      </button>
                      <button
                        type="button"
                        className="cc-btn"
                        data-testid={`oidc-delete-${p.slug}`}
                        disabled={deleteMutation.isPending || saveMutation.isPending}
                        onClick={() => setProviderToDelete(p)}
                        style={{ color: "var(--sev-critical-fg)" }}
                      >
                        <Trash2 size={12} /> Supprimer
                      </button>
                    </div>
                  </div>
                  <ConnectionCheckDetail check={check} testId={`oidc-detail-${p.slug}`} />

                  <div
                    style={{
                      display: "grid",
                      gridTemplateColumns: "repeat(auto-fit, minmax(220px, 1fr))",
                      gap: 8,
                      fontSize: 12,
                      color: "var(--text-secondary)",
                    }}
                  >
                    <div>
                      <span style={{ color: "var(--text-muted)" }}>Issuer : </span>
                      <code className="font-mono" style={{ fontSize: 11.5 }}>
                        {p.issuer_url}
                      </code>
                    </div>
                    <div>
                      <span style={{ color: "var(--text-muted)" }}>Client ID : </span>
                      <code className="font-mono" style={{ fontSize: 11.5 }}>
                        {p.client_id}
                      </code>
                    </div>
                    <div>
                      <span style={{ color: "var(--text-muted)" }}>Claim groupes : </span>
                      <code className="font-mono" style={{ fontSize: 11.5 }}>
                        {p.groups_claim}
                      </code>{" "}
                      ({p.group_mappings.length} règle{p.group_mappings.length > 1 ? "s" : ""})
                    </div>
                  </div>

                  <div
                    style={{
                      display: "flex",
                      alignItems: "center",
                      gap: 8,
                      fontSize: 11.5,
                      color: "var(--text-muted)",
                      flexWrap: "wrap",
                    }}
                  >
                    <span>Redirect URI :</span>
                    <code
                      className="font-mono"
                      style={{
                        background: "var(--bg-code)",
                        color: "var(--text-secondary)",
                        padding: "3px 7px",
                        borderRadius: 4,
                        fontSize: 11,
                      }}
                    >
                      {fullCallback}
                    </code>
                    <button
                      type="button"
                      className="cc-btn"
                      onClick={() => void copyCallbackUrl(p)}
                      style={{ padding: "2px 7px", fontSize: 11 }}
                    >
                      {copiedSlug === p.slug ? <Check size={11} /> : <Copy size={11} />}
                      {copiedSlug === p.slug ? "Copié" : "Copier"}
                    </button>
                  </div>
                </div>
              );
            })}
          </div>
        )}
        {deleteError && <p className="cc-wizard-feedback" role="alert">{deleteError}</p>}
      </section>
    </>
  );

  return (
    <div data-testid="sso-oidc-tab" style={{ display: "flex", flexDirection: "column", gap: 18 }}>
      <AdminWizard
        key={formVersion}
        focusOnMount={formVersion > 0}
        testId="oidc-provider-form"
        submitTestId="oidc-submit-btn"
        title={editingSlug ? `Modifier le fournisseur OIDC : ${editingSlug}` : "Ajouter un fournisseur OIDC"}
        saveLabel="Enregistrer"
        savingLabel="Vérification…"
        saving={saveMutation.isPending}
        onSave={() => {
          setFormError(null);
          setFormNotice(null);
          saveMutation.mutate();
        }}
        onCancel={editingSlug ? resetForm : undefined}
        feedback={
          formError
            ? { kind: "err", text: formError, testId: "oidc-form-error" }
            : formNotice
              ? { kind: "ok", text: formNotice, testId: "oidc-form-notice" }
              : null
        }
        steps={[
          {
            label: "Fournisseur",
            heading: "Identifier le fournisseur",
            help: "Le nom s’affiche sur la page de connexion. Le slug identifie le fournisseur et ne peut pas être modifié après sa création.",
            fields: (
              <>
                <label className="cc-wizard-field">
                  <span>Nom d’affichage</span>
                  <input
                    className="cc-input"
                    data-testid="oidc-display-name-input"
                    placeholder="SSO de l’entreprise"
                    value={displayName}
                    onChange={(e) => setDisplayName(e.target.value)}
                    required
                  />
                </label>
                <label className="cc-wizard-field">
                  <span>Slug unique</span>
                  <input
                    className="cc-input font-mono"
                    data-testid="oidc-slug-input"
                    placeholder="sso-entreprise"
                    value={slug}
                    onChange={(e) => setSlug(e.target.value)}
                    required={!editingSlug}
                    disabled={Boolean(editingSlug)}
                  />
                </label>
                <label className="cc-wizard-field">
                  <span>URL de l’émetteur OIDC</span>
                  <input
                    type="url"
                    className="cc-input font-mono"
                    data-testid="oidc-issuer-input"
                    placeholder="https://idp.example.com/realms/ephor"
                    value={issuerUrl}
                    onChange={(e) => setIssuerUrl(e.target.value)}
                    required
                  />
                </label>
              </>
            ),
          },
          {
            label: "Client OIDC",
            heading: "Configurer le client OIDC",
            help: "Utilisez les identifiants de l’application enregistrée auprès du fournisseur d’identité. Après l’enregistrement, l’URI de redirection est disponible dans la liste.",
            fields: (
              <>
                <label className="cc-wizard-field">
                  <span>Client ID</span>
                  <input
                    className="cc-input font-mono"
                    data-testid="oidc-client-id-input"
                    placeholder="ephor-console"
                    value={clientId}
                    onChange={(e) => setClientId(e.target.value)}
                    required
                  />
                </label>
                <div className="cc-wizard-field">
                  <label htmlFor="oidc-client-secret">Secret client</label>
                  <input
                    id="oidc-client-secret"
                    type="password"
                    autoComplete="new-password"
                    className="cc-input font-mono"
                    data-testid="oidc-client-secret-input"
                    aria-describedby="oidc-secret-hint"
                    value={clientSecret}
                    onChange={(e) => {
                      setClientSecret(e.target.value);
                      if (e.target.value) setClearClientSecret(false);
                    }}
                    disabled={clearClientSecret}
                  />
                  <small id="oidc-secret-hint" className="cc-wizard-hint">
                    {editingSlug ? "Laissez vide pour conserver le secret actuel." : "Facultatif pour un client public PKCE. Le secret est chiffré à l’enregistrement."}
                  </small>
                </div>
                {editingSlug && (
                  <label className="cc-wizard-check">
                    <input
                      type="checkbox"
                      checked={clearClientSecret}
                      onChange={(e) => {
                        setClearClientSecret(e.target.checked);
                        if (e.target.checked) setClientSecret("");
                      }}
                    />
                    Supprimer le secret client stocké
                  </label>
                )}
                <div className="cc-wizard-field">
                  <label htmlFor="oidc-scopes">Scopes OIDC</label>
                  <input
                    id="oidc-scopes"
                    className="cc-input font-mono"
                    data-testid="oidc-scopes-input"
                    aria-describedby="oidc-scopes-hint"
                    placeholder="openid profile email groups"
                    value={scopesText}
                    onChange={(e) => setScopesText(e.target.value)}
                  />
                  <small id="oidc-scopes-hint" className="cc-wizard-hint">
                    Requis : <code className="font-mono">openid</code> (ajouté automatiquement).
                    Recommandés : <code className="font-mono">profile</code>,{" "}
                    <code className="font-mono">email</code> et{" "}
                    <code className="font-mono">groups</code> pour le mapping de rôles.
                  </small>
                </div>
              </>
            ),
          },
          {
            label: "Groupes et options",
            heading: "Définir les groupes et l’activation",
            help: "Les équipes et rôles dérivés des groupes sont resynchronisés à chaque connexion SSO.",
            fields: (
              <>
                <label className="cc-wizard-field">
                  <span>Claim OIDC des groupes</span>
                  <input
                    className="cc-input font-mono"
                    data-testid="oidc-groups-claim-input"
                    placeholder="groups (ou realm_access.roles)"
                    value={groupsClaim}
                    onChange={(e) => setGroupsClaim(e.target.value)}
                  />
                </label>
                <div className="cc-wizard-mappings">
                  <h4>Correspondance des groupes</h4>
                  {mappings.length === 0 && (
                    <p className="cc-wizard-hint">Aucune règle. Associez un groupe à une équipe ou à un rôle si nécessaire.</p>
                  )}
                  {mappings.map((row, idx) => (
                    <fieldset className="cc-wizard-mapping" key={idx} data-testid={`oidc-mapping-row-${idx}`}>
                      <legend className="sr-only">Règle {idx + 1}</legend>
                      <label className="cc-wizard-field">
                        <span>Groupe IdP</span>
                        <input
                          className="cc-input font-mono"
                          placeholder="appsec-leads"
                          value={row.idp_group}
                          onChange={(e) => updateMapping(idx, { idp_group: e.target.value })}
                        />
                      </label>
                      <label className="cc-wizard-field">
                        <span>Équipe</span>
                        <select
                          className="cc-input"
                          value={row.team_slug}
                          onChange={(e) => updateMapping(idx, { team_slug: e.target.value })}
                        >
                          <option value="">Aucune équipe</option>
                          {teams.map((team) => (
                            <option key={team.id} value={team.slug}>{team.name} ({team.slug})</option>
                          ))}
                        </select>
                      </label>
                      <label className="cc-wizard-field">
                        <span>Rôle dans l’organisation</span>
                        <select
                          className="cc-input"
                          value={row.org_role}
                          onChange={(e) => updateMapping(idx, { org_role: e.target.value as "" | RbacRole })}
                        >
                          <option value="">Aucun rôle</option>
                          {ROLES.map((role) => (
                            <option key={role} value={role}>{roleLabel(role)}</option>
                          ))}
                        </select>
                      </label>
                      <button
                        type="button"
                        className="cc-btn"
                        aria-label={`Retirer la règle ${idx + 1}`}
                        onClick={() => setMappings((prev) => prev.filter((_, i) => i !== idx))}
                      >
                        <Trash2 size={13} aria-hidden="true" />
                      </button>
                    </fieldset>
                  ))}
                  <button
                    type="button"
                    className="cc-btn"
                    data-testid="oidc-add-mapping-btn"
                    onClick={() => setMappings((prev) => [...prev, { ...EMPTY_MAPPING }])}
                  >
                    <Plus size={12} /> Ajouter une règle
                  </button>
                </div>
                <label className="cc-wizard-check">
                  <input
                    type="checkbox"
                    data-testid="oidc-offline-jwks-toggle"
                    checked={offlineJwks}
                    onChange={(e) => setOfflineJwks(e.target.checked)}
                  />
                  Épingler les clés publiques JWKS (mode hors ligne)
                </label>
                {offlineJwks && (
                  <label className="cc-wizard-field">
                    <span>JWKS public (JSON)</span>
                    <textarea
                      rows={5}
                      className="cc-input font-mono"
                      data-testid="oidc-pinned-jwks-textarea"
                      placeholder='{"keys":[...]}'
                      value={pinnedJwksText}
                      onChange={(e) => setPinnedJwksText(e.target.value)}
                      required
                    />
                  </label>
                )}
                <label className="cc-wizard-check">
                  <input
                    type="checkbox"
                    data-testid="oidc-enabled-checkbox"
                    checked={enabled}
                    onChange={(e) => setEnabled(e.target.checked)}
                  />
                  Afficher le fournisseur sur la page de connexion
                </label>
              </>
            ),
          },
        ]}
      />
      {configuredProviders}
      <ConfirmDialog
        open={Boolean(providerToDelete)}
        title="Supprimer le fournisseur SSO OIDC ?"
        description={
          providerToDelete ? (
            <>
              Le fournisseur <strong>{providerToDelete.display_name}</strong> (
              <code className="font-mono">{providerToDelete.slug}</code>) et son secret client
              chiffré seront supprimés. Les utilisateurs ne pourront plus se connecter via ce
              fournisseur.
            </>
          ) : null
        }
        confirmLabel="Supprimer"
        pendingLabel="Suppression…"
        pending={deleteMutation.isPending}
        onCancel={() => setProviderToDelete(null)}
        onConfirm={() => {
          if (providerToDelete) deleteMutation.mutate(providerToDelete.slug);
        }}
      />
    </div>
  );
}
