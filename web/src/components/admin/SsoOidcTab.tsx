import { useEffect, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  Check,
  Copy,
  Edit3,
  KeyRound,
  Lock,
  Plus,
  Shield,
  Trash2,
  WifiOff,
  X,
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
  const [copiedSlug, setCopiedSlug] = useState<string | null>(null);

  useEffect(() => {
    resetForm();
  }, [organization.id]);

  const providersQuery = useQuery({
    queryKey: ["oidc-providers", organization.slug],
    queryFn: () => oidcApi.listProviders(organization.slug),
  });

  const teamsQuery = useQuery({
    queryKey: ["teams", organization.slug],
    queryFn: () => api.listTeams(organization.slug),
  });

  function resetForm() {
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
      });
    },
    onSuccess: (saved) => {
      const wasEdit = Boolean(editingSlug);
      resetForm();
      setFormNotice(
        wasEdit
          ? `Fournisseur OIDC '${saved.display_name}' mis à jour.`
          : `Fournisseur OIDC '${saved.display_name}' créé (client_secret chiffré en AEAD).`,
      );
      void queryClient.invalidateQueries({
        queryKey: ["oidc-providers", organization.slug],
      });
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
    onSuccess: (_data, deletedSlug) => {
      if (editingSlug === deletedSlug) {
        resetForm();
      }
      void queryClient.invalidateQueries({
        queryKey: ["oidc-providers", organization.slug],
      });
      void queryClient.invalidateQueries({ queryKey: ["auth-modes"] });
      void queryClient.invalidateQueries({ queryKey: ["public-auth-providers"] });
    },
    onError: (err) => {
      setFormError(
        err instanceof ApiClientError
          ? err.message
          : "Erreur lors de la suppression du fournisseur OIDC.",
      );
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

  return (
    <div data-testid="sso-oidc-tab" style={{ display: "flex", flexDirection: "column", gap: 18 }}>
      {/* Configured OIDC Providers List */}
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
            Aucun fournisseur OIDC configuré pour <strong>{organization.name}</strong>. Ajoutez un
            IdP ci-dessous (Okta, Entra ID, Keycloak, Ping, Authentik…).
          </div>
        ) : (
          <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
            {providers.map((p) => {
              const fullCallback = `${window.location.origin}${p.callback_path}`;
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

                    <div style={{ display: "flex", gap: 6 }}>
                      <button
                        type="button"
                        className="cc-btn"
                        data-testid={`oidc-edit-${p.slug}`}
                        onClick={() => startEdit(p)}
                      >
                        <Edit3 size={12} /> Modifier
                      </button>
                      <button
                        type="button"
                        className="cc-btn"
                        data-testid={`oidc-delete-${p.slug}`}
                        disabled={deleteMutation.isPending}
                        onClick={() => deleteMutation.mutate(p.slug)}
                        style={{ color: "var(--sev-critical-fg)" }}
                      >
                        <Trash2 size={12} /> Supprimer
                      </button>
                    </div>
                  </div>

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
      </section>

      {/* Create / Edit Provider Form */}
      <section className="cc-card">
        <div
          style={{
            display: "flex",
            justifyContent: "space-between",
            alignItems: "center",
            marginBottom: 12,
          }}
        >
          <h3 style={{ margin: 0, fontSize: 14, color: "var(--text-strong)" }}>
            {editingSlug
              ? `Modifier le fournisseur OIDC : ${editingSlug}`
              : "Ajouter un fournisseur OIDC"}
          </h3>
          {editingSlug && (
            <button type="button" className="cc-btn" onClick={resetForm}>
              <X size={13} /> Annuler
            </button>
          )}
        </div>

        <form
          data-testid="oidc-provider-form"
          onSubmit={(e) => {
            e.preventDefault();
            setFormError(null);
            setFormNotice(null);
            saveMutation.mutate();
          }}
          style={{ display: "flex", flexDirection: "column", gap: 14 }}
        >
          <div
            style={{
              display: "grid",
              gridTemplateColumns: "repeat(auto-fit, minmax(220px, 1fr))",
              gap: 12,
            }}
          >
            <label style={{ display: "flex", flexDirection: "column", gap: 4, fontSize: 12 }}>
              <span style={{ color: "var(--text-muted)", fontWeight: 600 }}>Slug unique</span>
              <input
                type="text"
                className="cc-input font-mono"
                data-testid="oidc-slug-input"
                placeholder="okta-corp"
                value={slug}
                onChange={(e) => setSlug(e.target.value)}
                required
                disabled={Boolean(editingSlug) || saveMutation.isPending}
              />
            </label>

            <label style={{ display: "flex", flexDirection: "column", gap: 4, fontSize: 12 }}>
              <span style={{ color: "var(--text-muted)", fontWeight: 600 }}>Nom affiché</span>
              <input
                type="text"
                className="cc-input"
                data-testid="oidc-display-name-input"
                placeholder="Okta Corporate SSO"
                value={displayName}
                onChange={(e) => setDisplayName(e.target.value)}
                required
                disabled={saveMutation.isPending}
              />
            </label>

            <label style={{ display: "flex", flexDirection: "column", gap: 4, fontSize: 12 }}>
              <span style={{ color: "var(--text-muted)", fontWeight: 600 }}>Issuer URL</span>
              <input
                type="url"
                className="cc-input font-mono"
                data-testid="oidc-issuer-input"
                placeholder="https://idp.example.com/realms/ephor"
                value={issuerUrl}
                onChange={(e) => setIssuerUrl(e.target.value)}
                required
                disabled={saveMutation.isPending}
              />
            </label>

            <label style={{ display: "flex", flexDirection: "column", gap: 4, fontSize: 12 }}>
              <span style={{ color: "var(--text-muted)", fontWeight: 600 }}>Client ID</span>
              <input
                type="text"
                className="cc-input font-mono"
                data-testid="oidc-client-id-input"
                placeholder="ephor-console"
                value={clientId}
                onChange={(e) => setClientId(e.target.value)}
                required
                disabled={saveMutation.isPending}
              />
            </label>

            <label style={{ display: "flex", flexDirection: "column", gap: 4, fontSize: 12 }}>
              <span style={{ color: "var(--text-muted)", fontWeight: 600 }}>
                Client Secret (chiffré AEAD, optionnel pour PKCE public)
              </span>
              <input
                type="password"
                autoComplete="new-password"
                className="cc-input font-mono"
                data-testid="oidc-client-secret-input"
                placeholder={
                  editingSlug
                    ? "Laisser vide pour conserver le secret actuel"
                    : "Optionnel pour client PKCE public"
                }
                value={clientSecret}
                onChange={(e) => {
                  setClientSecret(e.target.value);
                  if (e.target.value) setClearClientSecret(false);
                }}
                disabled={saveMutation.isPending || clearClientSecret}
              />
            </label>

            <label style={{ display: "flex", flexDirection: "column", gap: 4, fontSize: 12 }}>
              <span style={{ color: "var(--text-muted)", fontWeight: 600 }}>Scopes OIDC</span>
              <input
                type="text"
                className="cc-input font-mono"
                data-testid="oidc-scopes-input"
                placeholder="openid profile email groups"
                value={scopesText}
                onChange={(e) => setScopesText(e.target.value)}
                disabled={saveMutation.isPending}
              />
            </label>

            <label style={{ display: "flex", flexDirection: "column", gap: 4, fontSize: 12 }}>
              <span style={{ color: "var(--text-muted)", fontWeight: 600 }}>
                Claim de groupes (flat ou dot-path)
              </span>
              <input
                type="text"
                className="cc-input font-mono"
                data-testid="oidc-groups-claim-input"
                placeholder="groups (ou realm_access.roles)"
                value={groupsClaim}
                onChange={(e) => setGroupsClaim(e.target.value)}
                disabled={saveMutation.isPending}
              />
            </label>
          </div>

          <div style={{ display: "flex", gap: 18, flexWrap: "wrap", alignItems: "center" }}>
            <label
              style={{
                display: "inline-flex",
                alignItems: "center",
                gap: 7,
                fontSize: 12.5,
                cursor: "pointer",
              }}
            >
              <input
                type="checkbox"
                data-testid="oidc-enabled-checkbox"
                checked={enabled}
                onChange={(e) => setEnabled(e.target.checked)}
                disabled={saveMutation.isPending}
              />
              Fournisseur actif sur la page de connexion
            </label>

            {editingSlug && (
              <label
                style={{
                  display: "inline-flex",
                  alignItems: "center",
                  gap: 7,
                  fontSize: 12.5,
                  cursor: "pointer",
                  color: "var(--text-muted)",
                }}
              >
                <input
                  type="checkbox"
                  checked={clearClientSecret}
                  onChange={(e) => {
                    setClearClientSecret(e.target.checked);
                    if (e.target.checked) setClientSecret("");
                  }}
                  disabled={saveMutation.isPending}
                />
                Supprimer le client_secret stocké
              </label>
            )}
          </div>

          {/* Declarative Group Mapping Rules */}
          <div
            style={{
              border: "1px solid var(--border-subtle)",
              borderRadius: 8,
              padding: 12,
              background: "var(--bg-surface)",
              display: "flex",
              flexDirection: "column",
              gap: 10,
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
              <div>
                <div style={{ fontSize: 12.5, fontWeight: 600, color: "var(--text-strong)" }}>
                  Mapping déclaratif Groupes IdP → Teams / Rôles
                </div>
                <div style={{ fontSize: 11.5, color: "var(--text-muted)" }}>
                  Resynchronisé intégralement à chaque connexion SSO (retirer un groupe IdP révoque
                  immédiatement l&apos;accès au login suivant).
                </div>
              </div>
              <button
                type="button"
                className="cc-btn"
                data-testid="oidc-add-mapping-btn"
                onClick={() => setMappings((prev) => [...prev, { ...EMPTY_MAPPING }])}
                disabled={saveMutation.isPending}
              >
                <Plus size={12} /> Ajouter une règle
              </button>
            </div>

            {mappings.length === 0 ? (
              <div style={{ fontSize: 12, color: "var(--text-dim)" }}>
                Aucune règle définie. Cliquez sur « Ajouter une règle » pour mapper un groupe IdP
                vers une Team ou un rôle Organization.
              </div>
            ) : (
              <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
                {mappings.map((row, idx) => (
                  <div
                    key={idx}
                    data-testid={`oidc-mapping-row-${idx}`}
                    style={{
                      display: "grid",
                      gridTemplateColumns: "minmax(160px, 1.4fr) minmax(140px, 1fr) minmax(140px, 1fr) auto",
                      gap: 8,
                      alignItems: "center",
                    }}
                  >
                    <input
                      type="text"
                      className="cc-input font-mono"
                      placeholder="Nom groupe IdP (ex: appsec-leads)"
                      value={row.idp_group}
                      onChange={(e) =>
                        setMappings((prev) =>
                          prev.map((m, i) => (i === idx ? { ...m, idp_group: e.target.value } : m)),
                        )
                      }
                      disabled={saveMutation.isPending}
                    />
                    <select
                      className="cc-input"
                      value={row.team_slug}
                      onChange={(e) =>
                        setMappings((prev) =>
                          prev.map((m, i) => (i === idx ? { ...m, team_slug: e.target.value } : m)),
                        )
                      }
                      disabled={saveMutation.isPending}
                    >
                      <option value="">Aucune Team</option>
                      {teams.map((t) => (
                        <option key={t.id} value={t.slug}>
                          Team: {t.name} ({t.slug})
                        </option>
                      ))}
                    </select>
                    <select
                      className="cc-input"
                      value={row.org_role}
                      onChange={(e) =>
                        setMappings((prev) =>
                          prev.map((m, i) =>
                            i === idx
                              ? { ...m, org_role: e.target.value as "" | RbacRole }
                              : m,
                          ),
                        )
                      }
                      disabled={saveMutation.isPending}
                    >
                      <option value="">Aucun rôle Org</option>
                      {ROLES.map((r) => (
                        <option key={r} value={r}>
                          Org: {roleLabel(r)}
                        </option>
                      ))}
                    </select>
                    <button
                      type="button"
                      className="cc-btn"
                      title="Retirer cette règle"
                      onClick={() => setMappings((prev) => prev.filter((_, i) => i !== idx))}
                      disabled={saveMutation.isPending}
                    >
                      <Trash2 size={12} />
                    </button>
                  </div>
                ))}
              </div>
            )}
          </div>

          {/* Offline Air-Gapped Pinned JWKS Toggle */}
          <div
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
            <label
              style={{
                display: "inline-flex",
                alignItems: "center",
                gap: 8,
                fontSize: 12.5,
                fontWeight: 600,
                color: "var(--text-strong)",
                cursor: "pointer",
              }}
            >
              <input
                type="checkbox"
                data-testid="oidc-offline-jwks-toggle"
                checked={offlineJwks}
                onChange={(e) => setOfflineJwks(e.target.checked)}
                disabled={saveMutation.isPending}
              />
              <WifiOff size={14} />
              Mode hors-ligne air-gapped (JWKS public épinglé — zéro requête HTTP /jwks)
            </label>
            <div style={{ fontSize: 11.5, color: "var(--text-muted)" }}>
              Désactivé par défaut : ephor utilise son cache JWKS borné en mémoire avec
              rafraîchissement rate-limité automatique sur rotation de clé (<code>kid</code>{" "}
              inconnu). Activez cette option pour épingler les clés publiques JWKS hors-ligne.
            </div>
            {offlineJwks && (
              <textarea
                rows={6}
                className="cc-input font-mono"
                data-testid="oidc-pinned-jwks-textarea"
                placeholder='{"keys": [{"kty": "RSA", "use": "sig", "kid": "key-1", "n": "...", "e": "AQAB"}]}'
                value={pinnedJwksText}
                onChange={(e) => setPinnedJwksText(e.target.value)}
                disabled={saveMutation.isPending}
                style={{ fontSize: 11.5, resize: "vertical" }}
              />
            )}
          </div>

          {formError && (
            <div
              role="alert"
              data-testid="oidc-form-error"
              style={{
                fontSize: 12,
                color: "#fca5a5",
                background: "rgba(239, 68, 68, 0.14)",
                border: "1px solid rgba(239, 68, 68, 0.35)",
                borderRadius: 6,
                padding: "7px 10px",
              }}
            >
              {formError}
            </div>
          )}

          {formNotice && (
            <div
              data-testid="oidc-form-notice"
              style={{
                fontSize: 12,
                color: "var(--st-mitigated-fg)",
                background: "var(--st-mitigated-bg)",
                border: "1px solid rgba(34, 197, 94, 0.35)",
                borderRadius: 6,
                padding: "7px 10px",
              }}
            >
              {formNotice}
            </div>
          )}

          <div style={{ display: "flex", gap: 8 }}>
            <button
              type="submit"
              className="cc-btn cc-btn-primary"
              data-testid="oidc-submit-btn"
              disabled={saveMutation.isPending}
            >
              <KeyRound size={13} />
              {saveMutation.isPending
                ? "Enregistrement…"
                : editingSlug
                  ? "Mettre à jour le fournisseur OIDC"
                  : "Créer le fournisseur OIDC"}
            </button>
          </div>
        </form>
      </section>
    </div>
  );
}
