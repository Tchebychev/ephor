import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  AlertTriangle,
  CheckCircle2,
  Pencil,
  PlugZap,
  Plus,
  Server,
  ShieldCheck,
  Trash2,
  XCircle,
} from "lucide-react";

import { api, ApiClientError } from "../../api/client";
import type { AdminTabProps } from "../../extensions/registry";
import type {
  LdapGroupMapping,
  LdapProviderResponse,
  LdapTestConnectionResponse,
  LdapTlsMode,
  RbacRole,
} from "../../types/domain";
import { formatTimestamp } from "../../types/domain";

interface GroupMappingDraft {
  ldap_group: string;
  team_slug: string;
  organization_role: RbacRole | "";
}

interface LdapFormState {
  editingId: string | null;
  slug: string;
  display_name: string;
  url: string;
  tls_mode: LdapTlsMode;
  ca_cert_pem: string;
  bind_dn: string;
  bind_password: string;
  user_base_dn: string;
  user_filter_template: string;
  uid_attribute: string;
  email_attribute: string;
  display_name_attribute: string;
  group_attribute: string;
  group_base_dn: string;
  group_filter: string;
  enabled: boolean;
  group_mappings: GroupMappingDraft[];
}

const DEFAULT_FORM: LdapFormState = {
  editingId: null,
  slug: "",
  display_name: "",
  url: "ldaps://ad.corp.local:636",
  tls_mode: "ldaps",
  ca_cert_pem: "",
  bind_dn: "",
  bind_password: "",
  user_base_dn: "",
  user_filter_template: "(|(uid={username})(sAMAccountName={username})(mail={username}))",
  uid_attribute: "objectGUID",
  email_attribute: "mail",
  display_name_attribute: "displayName",
  group_attribute: "memberOf",
  group_base_dn: "",
  group_filter: "",
  enabled: true,
  group_mappings: [],
};

function providerToForm(provider: LdapProviderResponse): LdapFormState {
  return {
    editingId: provider.id,
    slug: provider.slug,
    display_name: provider.display_name,
    url: provider.url,
    tls_mode: provider.tls_mode,
    ca_cert_pem: provider.ca_cert_pem ?? "",
    bind_dn: provider.bind_dn,
    bind_password: "",
    user_base_dn: provider.user_base_dn,
    user_filter_template: provider.user_filter_template,
    uid_attribute: provider.uid_attribute,
    email_attribute: provider.email_attribute,
    display_name_attribute: provider.display_name_attribute,
    group_attribute: provider.group_attribute,
    group_base_dn: provider.group_base_dn ?? "",
    group_filter: provider.group_filter ?? "",
    enabled: provider.enabled,
    group_mappings: provider.group_mappings.map((m) => ({
      ldap_group: m.ldap_group,
      team_slug: m.team_slug ?? "",
      organization_role: m.organization_role ?? "",
    })),
  };
}

function tlsBadgeStyle(mode: LdapTlsMode): { label: string; style: React.CSSProperties } {
  switch (mode) {
    case "ldaps":
      return {
        label: "LDAPS (TLS)",
        style: { background: "var(--st-mitigated-bg)", color: "var(--st-mitigated-fg)" },
      };
    case "starttls":
      return {
        label: "StartTLS",
        style: { background: "var(--pil-sast-bg)", color: "var(--pil-sast-fg)" },
      };
    case "insecure_dev_only":
      return {
        label: "Insecure Dev",
        style: { background: "var(--sev-medium-bg)", color: "var(--sev-medium-fg)" },
      };
  }
}

export function LdapAdminTab({ organization }: AdminTabProps) {
  const queryClient = useQueryClient();
  const [form, setForm] = useState<LdapFormState>(DEFAULT_FORM);
  const [formError, setFormError] = useState<string | null>(null);
  const [formSuccess, setFormSuccess] = useState<string | null>(null);
  const [testResult, setTestResult] = useState<{
    slug: string;
    result: LdapTestConnectionResponse;
  } | null>(null);

  const providersQuery = useQuery({
    queryKey: ["ldap-providers", organization.slug],
    queryFn: () => api.listLdapProviders(organization.slug),
  });

  const teamsQuery = useQuery({
    queryKey: ["teams", organization.slug],
    queryFn: () => api.listTeams(organization.slug),
  });

  const saveMutation = useMutation({
    mutationFn: async () => {
      const cleanedMappings: LdapGroupMapping[] = form.group_mappings
        .filter((m) => m.ldap_group.trim().length > 0)
        .map((m) => ({
          ldap_group: m.ldap_group.trim(),
          team_slug: m.team_slug.trim() ? m.team_slug.trim() : null,
          organization_role: m.organization_role || null,
        }));

      const commonFields = {
        display_name: form.display_name.trim(),
        url: form.url.trim(),
        tls_mode: form.tls_mode,
        ca_cert_pem: form.ca_cert_pem.trim() ? form.ca_cert_pem.trim() : null,
        bind_dn: form.bind_dn.trim(),
        user_base_dn: form.user_base_dn.trim(),
        user_filter_template: form.user_filter_template.trim(),
        uid_attribute: form.uid_attribute.trim() || "objectGUID",
        email_attribute: form.email_attribute.trim() || "mail",
        display_name_attribute: form.display_name_attribute.trim() || "displayName",
        group_attribute: form.group_attribute.trim() || "memberOf",
        group_base_dn: form.group_base_dn.trim() ? form.group_base_dn.trim() : null,
        group_filter: form.group_filter.trim() ? form.group_filter.trim() : null,
        group_mappings: cleanedMappings,
        enabled: form.enabled,
      };

      if (form.editingId) {
        return api.updateLdapProvider(organization.slug, form.editingId, {
          ...commonFields,
          bind_password: form.bind_password ? form.bind_password : null,
        });
      }

      return api.createLdapProvider(organization.slug, {
        ...commonFields,
        slug: form.slug.trim(),
        bind_password: form.bind_password,
      });
    },
    onSuccess: (saved) => {
      setFormError(null);
      setFormSuccess(
        form.editingId
          ? `Fournisseur LDAP « ${saved.display_name} » mis à jour.`
          : `Fournisseur LDAP « ${saved.display_name} » créé (mot de passe bind chiffré AES-256-GCM).`,
      );
      setForm(DEFAULT_FORM);
      void queryClient.invalidateQueries({ queryKey: ["ldap-providers", organization.slug] });
      void queryClient.invalidateQueries({ queryKey: ["auth-modes"] });
    },
    onError: (err) => {
      setFormSuccess(null);
      setFormError(
        err instanceof ApiClientError
          ? err.message
          : "Erreur lors de l'enregistrement du fournisseur LDAP.",
      );
    },
  });

  const deleteMutation = useMutation({
    mutationFn: (id: string) => api.deleteLdapProvider(organization.slug, id),
    onSuccess: () => {
      setTestResult(null);
      void queryClient.invalidateQueries({ queryKey: ["ldap-providers", organization.slug] });
      void queryClient.invalidateQueries({ queryKey: ["auth-modes"] });
    },
    onError: (err) => {
      setFormError(
        err instanceof ApiClientError ? err.message : "Erreur lors de la suppression du fournisseur.",
      );
    },
  });

  const testMutation = useMutation({
    mutationFn: async (provider: LdapProviderResponse) => {
      const result = await api.testLdapProvider(organization.slug, provider.id);
      return { slug: provider.slug, result };
    },
    onSuccess: (payload) => {
      setFormError(null);
      setTestResult(payload);
    },
    onError: (err) => {
      setFormError(
        err instanceof ApiClientError ? err.message : "Échec du test de connexion LDAP.",
      );
    },
  });

  const providers = providersQuery.data ?? [];
  const teams = teamsQuery.data ?? [];

  function addGroupMappingRow() {
    setForm((prev) => ({
      ...prev,
      group_mappings: [
        ...prev.group_mappings,
        { ldap_group: "", team_slug: "", organization_role: "" },
      ],
    }));
  }

  function updateGroupMappingRow(index: number, patch: Partial<GroupMappingDraft>) {
    setForm((prev) => ({
      ...prev,
      group_mappings: prev.group_mappings.map((row, idx) =>
        idx === index ? { ...row, ...patch } : row,
      ),
    }));
  }

  function removeGroupMappingRow(index: number) {
    setForm((prev) => ({
      ...prev,
      group_mappings: prev.group_mappings.filter((_, idx) => idx !== index),
    }));
  }

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 18 }} data-testid="ldap-admin-tab">
      {/* Live connection test banner */}
      {testResult && (
        <section
          data-testid="ldap-test-result"
          style={{
            background: testResult.result.ok
              ? "rgba(16, 185, 129, 0.12)"
              : "rgba(239, 68, 68, 0.14)",
            border: `1px solid ${
              testResult.result.ok ? "rgba(16, 185, 129, 0.4)" : "rgba(239, 68, 68, 0.4)"
            }`,
            borderRadius: 8,
            padding: 12,
            display: "flex",
            alignItems: "center",
            justifyContent: "space-between",
            gap: 12,
          }}
        >
          <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
            {testResult.result.ok ? (
              <CheckCircle2 size={18} style={{ color: "#34d399", flexShrink: 0 }} />
            ) : (
              <XCircle size={18} style={{ color: "#f87171", flexShrink: 0 }} />
            )}
            <div>
              <div style={{ fontSize: 13, fontWeight: 600, color: "var(--text-strong)" }}>
                Test LDAP ({testResult.slug}) :{" "}
                {testResult.result.ok ? "Connexion réussie" : "Échec de connexion"} ·{" "}
                <span className="font-mono">{testResult.result.latency_ms} ms</span>
              </div>
              <div style={{ fontSize: 12, color: "var(--text-secondary)" }}>
                {testResult.result.message}
              </div>
            </div>
          </div>
          <button
            type="button"
            className="cc-btn"
            onClick={() => setTestResult(null)}
            style={{ padding: "4px 8px", fontSize: 11.5 }}
          >
            Fermer
          </button>
        </section>
      )}

      {/* Existing Providers Table */}
      <section className="cc-card" data-testid="ldap-providers-table">
        <div
          style={{
            display: "flex",
            justifyContent: "space-between",
            alignItems: "center",
            marginBottom: 12,
          }}
        >
          <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
            <Server size={15} style={{ color: "var(--accent-border)" }} />
            <h3 style={{ margin: 0, fontSize: 14, color: "var(--text-strong)" }}>
              Annuaires LDAP / Active Directory ({providers.length})
            </h3>
          </div>
          <span style={{ fontSize: 11.5, color: "var(--text-muted)" }}>
            100% pure-Rust · `rustls` · Échappement RFC 4515 · Zéro auto-fusion par email
          </span>
        </div>

        {providers.length === 0 ? (
          <div style={{ fontSize: 12.5, color: "var(--text-muted)" }}>
            Aucun annuaire LDAP configuré pour cette Organization.
          </div>
        ) : (
          <table style={{ width: "100%", borderCollapse: "collapse", fontSize: 12.5 }}>
            <thead>
              <tr style={{ borderBottom: "1px solid var(--border-subtle)", textAlign: "left" }}>
                <th style={{ padding: "7px 8px", color: "var(--text-dim)" }}>Nom / Slug</th>
                <th style={{ padding: "7px 8px", color: "var(--text-dim)" }}>Endpoint</th>
                <th style={{ padding: "7px 8px", color: "var(--text-dim)" }}>Transport TLS</th>
                <th style={{ padding: "7px 8px", color: "var(--text-dim)" }}>Mappings</th>
                <th style={{ padding: "7px 8px", color: "var(--text-dim)" }}>Statut</th>
                <th style={{ padding: "7px 8px", color: "var(--text-dim)" }}>Mis à jour</th>
                <th style={{ padding: "7px 8px", color: "var(--text-dim)" }}>Actions</th>
              </tr>
            </thead>
            <tbody>
              {providers.map((p) => {
                const tlsBadge = tlsBadgeStyle(p.tls_mode);
                return (
                  <tr
                    key={p.id}
                    data-testid={`ldap-provider-row-${p.slug}`}
                    style={{ borderBottom: "1px solid var(--border-row)" }}
                  >
                    <td style={{ padding: "8px" }}>
                      <div style={{ fontWeight: 600, color: "var(--text-strong)" }}>
                        {p.display_name}
                      </div>
                      <div className="font-mono" style={{ fontSize: 11, color: "var(--text-dim)" }}>
                        {p.slug}
                      </div>
                    </td>
                    <td className="font-mono" style={{ padding: "8px", fontSize: 11.5 }}>
                      {p.url}
                      {p.has_ca_cert_pem && (
                        <div style={{ fontSize: 10.5, color: "var(--text-muted)" }}>
                          CA PEM privée configurée
                        </div>
                      )}
                    </td>
                    <td style={{ padding: "8px" }}>
                      <span className="cc-badge" style={tlsBadge.style}>
                        {tlsBadge.label}
                      </span>
                    </td>
                    <td style={{ padding: "8px", color: "var(--text-muted)" }}>
                      {p.group_mappings.length} règle(s)
                    </td>
                    <td style={{ padding: "8px" }}>
                      <span
                        className="cc-badge"
                        style={
                          p.enabled
                            ? {
                                background: "var(--st-mitigated-bg)",
                                color: "var(--st-mitigated-fg)",
                              }
                            : { background: "var(--st-open-bg)", color: "var(--st-open-fg)" }
                        }
                      >
                        {p.enabled ? "Actif" : "Désactivé"}
                      </span>
                    </td>
                    <td style={{ padding: "8px", color: "var(--text-muted)", fontSize: 11.5 }}>
                      {formatTimestamp(p.updated_at)}
                    </td>
                    <td style={{ padding: "8px" }}>
                      <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
                        <button
                          type="button"
                          className="cc-btn"
                          data-testid={`ldap-test-btn-${p.slug}`}
                          disabled={testMutation.isPending}
                          onClick={() => testMutation.mutate(p)}
                          style={{ padding: "4px 8px", fontSize: 11.5 }}
                        >
                          <PlugZap size={12} /> Tester
                        </button>
                        <button
                          type="button"
                          className="cc-btn"
                          data-testid={`ldap-edit-btn-${p.slug}`}
                          onClick={() => {
                            setFormError(null);
                            setFormSuccess(null);
                            setForm(providerToForm(p));
                          }}
                          style={{ padding: "4px 8px", fontSize: 11.5 }}
                        >
                          <Pencil size={12} /> Éditer
                        </button>
                        <button
                          type="button"
                          className="cc-btn cc-btn-danger"
                          data-testid={`ldap-delete-btn-${p.slug}`}
                          disabled={deleteMutation.isPending}
                          onClick={() => deleteMutation.mutate(p.id)}
                          style={{ padding: "4px 8px", fontSize: 11.5 }}
                        >
                          <Trash2 size={12} /> Supprimer
                        </button>
                      </div>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        )}
      </section>

      {/* Create / Edit Provider Form */}
      <section className="cc-card" data-testid="ldap-provider-form">
        <div
          style={{
            display: "flex",
            justifyContent: "space-between",
            alignItems: "center",
            marginBottom: 12,
          }}
        >
          <h3 style={{ margin: 0, fontSize: 14, color: "var(--text-strong)" }}>
            {form.editingId
              ? `Modifier l'annuaire LDAP (${form.slug})`
              : "Configurer un annuaire LDAP / Active Directory"}
          </h3>
          {form.editingId && (
            <button
              type="button"
              className="cc-btn"
              onClick={() => {
                setForm(DEFAULT_FORM);
                setFormError(null);
              }}
              style={{ fontSize: 11.5 }}
            >
              Annuler l&apos;édition
            </button>
          )}
        </div>

        <form
          onSubmit={(e) => {
            e.preventDefault();
            saveMutation.mutate();
          }}
          style={{ display: "flex", flexDirection: "column", gap: 14 }}
        >
          <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr 140px", gap: 10 }}>
            <label style={{ display: "flex", flexDirection: "column", gap: 4, fontSize: 12 }}>
              <span style={{ color: "var(--text-muted)", fontWeight: 600 }}>Nom affiché</span>
              <input
                className="cc-input"
                data-testid="ldap-display-name-input"
                placeholder="Corporate Active Directory"
                value={form.display_name}
                onChange={(e) => setForm({ ...form, display_name: e.target.value })}
                required
              />
            </label>

            <label style={{ display: "flex", flexDirection: "column", gap: 4, fontSize: 12 }}>
              <span style={{ color: "var(--text-muted)", fontWeight: 600 }}>Slug unique</span>
              <input
                className="cc-input font-mono"
                data-testid="ldap-slug-input"
                placeholder="corp-ad"
                value={form.slug}
                onChange={(e) => setForm({ ...form, slug: e.target.value })}
                disabled={Boolean(form.editingId)}
                required
              />
            </label>

            <label
              style={{
                display: "flex",
                alignItems: "center",
                gap: 8,
                fontSize: 12,
                paddingTop: 20,
              }}
            >
              <input
                type="checkbox"
                data-testid="ldap-enabled-checkbox"
                checked={form.enabled}
                onChange={(e) => setForm({ ...form, enabled: e.target.checked })}
              />
              <span>Activé</span>
            </label>
          </div>

          <div style={{ display: "grid", gridTemplateColumns: "1fr 220px", gap: 10 }}>
            <label style={{ display: "flex", flexDirection: "column", gap: 4, fontSize: 12 }}>
              <span style={{ color: "var(--text-muted)", fontWeight: 600 }}>URL LDAP</span>
              <input
                className="cc-input font-mono"
                data-testid="ldap-url-input"
                placeholder="ldaps://ad.corp.local:636"
                value={form.url}
                onChange={(e) => setForm({ ...form, url: e.target.value })}
                required
              />
            </label>

            <label style={{ display: "flex", flexDirection: "column", gap: 4, fontSize: 12 }}>
              <span style={{ color: "var(--text-muted)", fontWeight: 600 }}>Mode TLS</span>
              <select
                className="cc-input"
                data-testid="ldap-tls-mode-select"
                value={form.tls_mode}
                onChange={(e) => setForm({ ...form, tls_mode: e.target.value as LdapTlsMode })}
              >
                <option value="ldaps">LDAPS (ldaps://, recommandé)</option>
                <option value="starttls">StartTLS (ldap:// + upgrade TLS)</option>
                <option value="insecure_dev_only">Insecure Dev Only (ldap:// en clair)</option>
              </select>
            </label>
          </div>

          {form.tls_mode === "insecure_dev_only" && (
            <div
              style={{
                display: "flex",
                alignItems: "center",
                gap: 8,
                fontSize: 12,
                color: "var(--sev-medium-fg)",
                background: "var(--sev-medium-bg)",
                border: "1px solid var(--sev-medium-bd)",
                borderRadius: 6,
                padding: "7px 10px",
              }}
            >
              <AlertTriangle size={14} style={{ flexShrink: 0 }} />
              <span>
                Mode développement non chiffré : les identifiants transitent en clair. Utilise
                LDAPS ou StartTLS en production.
              </span>
            </div>
          )}

          <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 10 }}>
            <label style={{ display: "flex", flexDirection: "column", gap: 4, fontSize: 12 }}>
              <span style={{ color: "var(--text-muted)", fontWeight: 600 }}>Service Bind DN</span>
              <input
                className="cc-input font-mono"
                data-testid="ldap-bind-dn-input"
                placeholder="cn=ephor-svc,ou=service,dc=corp,dc=local"
                value={form.bind_dn}
                onChange={(e) => setForm({ ...form, bind_dn: e.target.value })}
                required
              />
            </label>

            <label style={{ display: "flex", flexDirection: "column", gap: 4, fontSize: 12 }}>
              <span style={{ color: "var(--text-muted)", fontWeight: 600 }}>
                Service Bind Password{" "}
                <span style={{ fontWeight: 400, color: "var(--text-dim)" }}>
                  (chiffré AEAD AES-256-GCM
                  {form.editingId ? " · laisser vide pour conserver" : ""})
                </span>
              </span>
              <input
                type="password"
                className="cc-input"
                data-testid="ldap-bind-password-input"
                placeholder={form.editingId ? "•••••••• (inchangé)" : "Mot de passe compte service"}
                value={form.bind_password}
                onChange={(e) => setForm({ ...form, bind_password: e.target.value })}
                required={!form.editingId}
              />
            </label>
          </div>

          <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 10 }}>
            <label style={{ display: "flex", flexDirection: "column", gap: 4, fontSize: 12 }}>
              <span style={{ color: "var(--text-muted)", fontWeight: 600 }}>User Base DN</span>
              <input
                className="cc-input font-mono"
                data-testid="ldap-user-base-dn-input"
                placeholder="ou=people,dc=corp,dc=local"
                value={form.user_base_dn}
                onChange={(e) => setForm({ ...form, user_base_dn: e.target.value })}
                required
              />
            </label>

            <label style={{ display: "flex", flexDirection: "column", gap: 4, fontSize: 12 }}>
              <span style={{ color: "var(--text-muted)", fontWeight: 600 }}>
                User Filter Template (échappement RFC 4515 sur {"{username}"})
              </span>
              <input
                className="cc-input font-mono"
                data-testid="ldap-user-filter-input"
                value={form.user_filter_template}
                onChange={(e) => setForm({ ...form, user_filter_template: e.target.value })}
                required
              />
            </label>
          </div>

          <div style={{ display: "grid", gridTemplateColumns: "repeat(4, 1fr)", gap: 10 }}>
            <label style={{ display: "flex", flexDirection: "column", gap: 4, fontSize: 12 }}>
              <span style={{ color: "var(--text-muted)", fontWeight: 600 }}>UID immuable</span>
              <input
                className="cc-input font-mono"
                value={form.uid_attribute}
                onChange={(e) => setForm({ ...form, uid_attribute: e.target.value })}
              />
            </label>
            <label style={{ display: "flex", flexDirection: "column", gap: 4, fontSize: 12 }}>
              <span style={{ color: "var(--text-muted)", fontWeight: 600 }}>Attribut Email</span>
              <input
                className="cc-input font-mono"
                value={form.email_attribute}
                onChange={(e) => setForm({ ...form, email_attribute: e.target.value })}
              />
            </label>
            <label style={{ display: "flex", flexDirection: "column", gap: 4, fontSize: 12 }}>
              <span style={{ color: "var(--text-muted)", fontWeight: 600 }}>Nom complet</span>
              <input
                className="cc-input font-mono"
                value={form.display_name_attribute}
                onChange={(e) => setForm({ ...form, display_name_attribute: e.target.value })}
              />
            </label>
            <label style={{ display: "flex", flexDirection: "column", gap: 4, fontSize: 12 }}>
              <span style={{ color: "var(--text-muted)", fontWeight: 600 }}>Attribut Groupes</span>
              <input
                className="cc-input font-mono"
                value={form.group_attribute}
                onChange={(e) => setForm({ ...form, group_attribute: e.target.value })}
              />
            </label>
          </div>

          <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 10 }}>
            <label style={{ display: "flex", flexDirection: "column", gap: 4, fontSize: 12 }}>
              <span style={{ color: "var(--text-muted)", fontWeight: 600 }}>
                Group Base DN (optionnel · OpenLDAP / posixGroup)
              </span>
              <input
                className="cc-input font-mono"
                placeholder="ou=groups,dc=corp,dc=local"
                value={form.group_base_dn}
                onChange={(e) => setForm({ ...form, group_base_dn: e.target.value })}
              />
            </label>
            <label style={{ display: "flex", flexDirection: "column", gap: 4, fontSize: 12 }}>
              <span style={{ color: "var(--text-muted)", fontWeight: 600 }}>
                Group Filter (optionnel · {"{dn}"} / {"{username}"})
              </span>
              <input
                className="cc-input font-mono"
                placeholder="(|(member={dn})(memberUid={username}))"
                value={form.group_filter}
                onChange={(e) => setForm({ ...form, group_filter: e.target.value })}
              />
            </label>
          </div>

          <label style={{ display: "flex", flexDirection: "column", gap: 4, fontSize: 12 }}>
            <span style={{ color: "var(--text-muted)", fontWeight: 600 }}>
              CA TLS privée PEM (optionnel · PKI interne / air-gapped)
            </span>
            <textarea
              className="cc-input font-mono"
              rows={3}
              placeholder="Coller le certificat racine PEM X.509 de l'autorité interne..."
              value={form.ca_cert_pem}
              onChange={(e) => setForm({ ...form, ca_cert_pem: e.target.value })}
              style={{ resize: "vertical", fontSize: 11.5 }}
            />
          </label>

          {/* Dynamic Group Mappings */}
          <div
            style={{
              border: "1px solid var(--border-subtle)",
              borderRadius: 8,
              padding: 12,
              display: "flex",
              flexDirection: "column",
              gap: 10,
            }}
          >
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
              <div>
                <div style={{ fontSize: 12.5, fontWeight: 600, color: "var(--text-strong)" }}>
                  Mapping dynamique Groupes LDAP → Teams & Rôles
                </div>
                <div style={{ fontSize: 11, color: "var(--text-muted)" }}>
                  Resynchronisé à chaque login : tout retrait d&apos;un groupe LDAP révoque
                  automatiquement l&apos;accès correspondant.
                </div>
              </div>
              <button
                type="button"
                className="cc-btn"
                data-testid="ldap-add-mapping-btn"
                onClick={addGroupMappingRow}
                style={{ fontSize: 11.5 }}
              >
                <Plus size={12} /> Ajouter une règle
              </button>
            </div>

            {form.group_mappings.map((row, idx) => (
              <div
                key={idx}
                style={{
                  display: "grid",
                  gridTemplateColumns: "1fr 180px 160px auto",
                  gap: 8,
                  alignItems: "center",
                }}
              >
                <input
                  className="cc-input font-mono"
                  placeholder="CN=AppSec,OU=Groups,DC=corp,DC=local ou appsec"
                  value={row.ldap_group}
                  onChange={(e) => updateGroupMappingRow(idx, { ldap_group: e.target.value })}
                  required
                />
                <select
                  className="cc-input"
                  value={row.team_slug}
                  onChange={(e) => updateGroupMappingRow(idx, { team_slug: e.target.value })}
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
                  value={row.organization_role}
                  onChange={(e) =>
                    updateGroupMappingRow(idx, {
                      organization_role: e.target.value as RbacRole | "",
                    })
                  }
                >
                  <option value="">Aucun rôle Org</option>
                  <option value="viewer">Viewer</option>
                  <option value="developer">Developer</option>
                  <option value="security_lead">SecurityLead</option>
                  <option value="admin">Admin</option>
                </select>
                <button
                  type="button"
                  className="cc-btn cc-btn-danger"
                  onClick={() => removeGroupMappingRow(idx)}
                  aria-label="Supprimer cette règle"
                  style={{ padding: "5px 7px" }}
                >
                  <Trash2 size={12} />
                </button>
              </div>
            ))}
          </div>

          {formError && (
            <div
              role="alert"
              data-testid="ldap-form-error"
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

          {formSuccess && (
            <div
              data-testid="ldap-form-success"
              style={{
                fontSize: 12,
                color: "#6ee7b7",
                background: "rgba(16, 185, 129, 0.14)",
                border: "1px solid rgba(16, 185, 129, 0.35)",
                borderRadius: 6,
                padding: "7px 10px",
              }}
            >
              {formSuccess}
            </div>
          )}

          <div style={{ display: "flex", justifyContent: "flex-end" }}>
            <button
              type="submit"
              className="cc-btn cc-btn-primary"
              data-testid="ldap-save-btn"
              disabled={saveMutation.isPending}
            >
              <ShieldCheck size={14} />
              {saveMutation.isPending
                ? "Enregistrement…"
                : form.editingId
                  ? "Mettre à jour LDAP"
                  : "Enregistrer l'annuaire LDAP"}
            </button>
          </div>
        </form>
      </section>
    </div>
  );
}
