import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  AlertTriangle,
  CheckCircle2,
  Pencil,
  PlugZap,
  Plus,
  Server,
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
import { ConfirmDialog } from "../ConfirmDialog";
import { AdminWizard } from "./AdminWizard";
import {
  ConnectionStatusBadge,
  type ConnectionCheckState,
} from "./ConnectionStatusBadge";
import { IntegrationHealthBadge } from "./IntegrationHealthBadge";
import { useIntegrationHealth } from "./useIntegrationHealth";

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
  const [formVersion, setFormVersion] = useState(0);
  const [formError, setFormError] = useState<string | null>(null);
  const [formSuccess, setFormSuccess] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);
  const [providerToDelete, setProviderToDelete] = useState<LdapProviderResponse | null>(null);
  const [testResult, setTestResult] = useState<{
    slug: string;
    result: LdapTestConnectionResponse;
  } | null>(null);
  const [providerChecks, setProviderChecks] = useState<Record<string, ConnectionCheckState>>({});

  const providersQuery = useQuery({
    queryKey: ["ldap-providers", organization.slug],
    queryFn: () => api.listLdapProviders(organization.slug),
  });
  const integrationHealth = useIntegrationHealth(organization.slug);

  const teamsQuery = useQuery({
    queryKey: ["teams", organization.slug],
    queryFn: () => api.listTeams(organization.slug),
  });

  function loadForm(next: LdapFormState) {
    setFormVersion((version) => version + 1);
    setForm(next);
    setFormError(null);
    setFormSuccess(null);
  }

  function updateForm(patch: Partial<LdapFormState>) {
    setForm((prev) => ({ ...prev, ...patch }));
  }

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
          verify_connection: true,
        });
      }

      return api.createLdapProvider(organization.slug, {
        ...commonFields,
        slug: form.slug.trim(),
        bind_password: form.bind_password,
        verify_connection: true,
      });
    },
    onSuccess: (saved) => {
      const wasEdit = Boolean(form.editingId);
      loadForm(DEFAULT_FORM);
      setProviderChecks((prev) => ({
        ...prev,
        [saved.id]: {
          status: "ok",
          message: "Bind LDAP vérifié à l'enregistrement.",
        },
      }));
      setFormSuccess(
        wasEdit
          ? `Fournisseur LDAP « ${saved.display_name} » vérifié et mis à jour.`
          : `Fournisseur LDAP « ${saved.display_name} » vérifié et créé (mot de passe bind chiffré AES-256-GCM).`,
      );
      void queryClient.invalidateQueries({ queryKey: ["ldap-providers", organization.slug] });
      void queryClient.invalidateQueries({ queryKey: ["integration-health", organization.slug] });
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
    onMutate: () => setActionError(null),
    onSuccess: (_data, id) => {
      setProviderToDelete(null);
      if (form.editingId === id) loadForm(DEFAULT_FORM);
      setTestResult(null);
      setProviderChecks((prev) => {
        const next = { ...prev };
        delete next[id];
        return next;
      });
      void queryClient.invalidateQueries({ queryKey: ["ldap-providers", organization.slug] });
      void queryClient.invalidateQueries({ queryKey: ["integration-health", organization.slug] });
      void queryClient.invalidateQueries({ queryKey: ["auth-modes"] });
    },
    onError: (err) => {
      setProviderToDelete(null);
      setActionError(
        err instanceof ApiClientError ? err.message : "Erreur lors de la suppression du fournisseur.",
      );
    },
  });

  const testMutation = useMutation({
    mutationFn: async (provider: LdapProviderResponse) => {
      const result = await api.testLdapProvider(organization.slug, provider.id);
      return { id: provider.id, slug: provider.slug, result };
    },
    onMutate: (provider) => {
      setActionError(null);
      setProviderChecks((prev) => ({
        ...prev,
        [provider.id]: { status: "testing" },
      }));
    },
    onSuccess: (payload) => {
      setTestResult({ slug: payload.slug, result: payload.result });
      setProviderChecks((prev) => ({
        ...prev,
        [payload.id]: payload.result.ok
          ? {
              status: "ok",
              message: payload.result.message,
              latencyMs: payload.result.latency_ms,
            }
          : {
              status: "error",
              message: payload.result.message,
              latencyMs: payload.result.latency_ms,
            },
      }));
    },
    onError: (err, provider) => {
      const msg =
        err instanceof ApiClientError ? err.message : "Échec du test de connexion LDAP.";
      setActionError(msg);
      setProviderChecks((prev) => ({
        ...prev,
        [provider.id]: { status: "error", message: msg },
      }));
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

  const configuredDirectories = (
    <>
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
                const check: ConnectionCheckState = providerChecks[p.id] ?? {
                  status: "untested",
                };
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
                      <div style={{ display: "flex", flexDirection: "column", gap: 4, alignItems: "flex-start" }}>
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
                        <ConnectionStatusBadge
                          check={check}
                          testId={`ldap-conn-status-${p.slug}`}
                        />
                        {p.enabled && (
                          <IntegrationHealthBadge
                            health={integrationHealth.healthById.get(p.id)}
                            loading={integrationHealth.isLoading}
                            unavailable={integrationHealth.unavailable}
                            testId={`ldap-health-${p.id}`}
                          />
                        )}
                      </div>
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
                          disabled={check.status === "testing" || saveMutation.isPending}
                          onClick={() => testMutation.mutate(p)}
                          style={{ padding: "4px 8px", fontSize: 11.5 }}
                        >
                          <PlugZap size={12} /> Tester
                        </button>
                        <button
                          type="button"
                          className="cc-btn"
                          data-testid={`ldap-edit-btn-${p.slug}`}
                          onClick={() => loadForm(providerToForm(p))}
                          disabled={saveMutation.isPending}
                          style={{ padding: "4px 8px", fontSize: 11.5 }}
                        >
                          <Pencil size={12} /> Éditer
                        </button>
                        <button
                          type="button"
                          className="cc-btn cc-btn-danger"
                          data-testid={`ldap-delete-btn-${p.slug}`}
                          disabled={deleteMutation.isPending || saveMutation.isPending}
                          onClick={() => setProviderToDelete(p)}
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
        {actionError && <p className="cc-wizard-feedback" role="alert">{actionError}</p>}
      </section>
    </>
  );

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 18 }} data-testid="ldap-admin-tab">
      <AdminWizard
        key={formVersion}
        focusOnMount={formVersion > 0}
        testId="ldap-provider-form"
        submitTestId="ldap-save-btn"
        title={form.editingId
          ? `Modifier l’annuaire LDAP : ${form.slug}`
          : "Ajouter un annuaire LDAP / Active Directory"}
        saveLabel="Enregistrer"
        savingLabel="Vérification…"
        saving={saveMutation.isPending}
        onSave={() => {
          setFormError(null);
          setFormSuccess(null);
          saveMutation.mutate();
        }}
        onCancel={form.editingId ? () => loadForm(DEFAULT_FORM) : undefined}
        feedback={
          formError
            ? { kind: "err", text: formError, testId: "ldap-form-error" }
            : formSuccess
              ? { kind: "ok", text: formSuccess, testId: "ldap-form-success" }
              : null
        }
        steps={[
          {
            label: "Connexion",
            heading: "Configurer la connexion LDAP",
            help: "Utilisez LDAPS ou StartTLS en production. La connexion est vérifiée à l’enregistrement et peut être retestée à tout moment depuis la liste.",
            fields: (
              <>
                <label className="cc-wizard-field">
                  <span>Nom d’affichage</span>
                  <input
                    className="cc-input"
                    data-testid="ldap-display-name-input"
                    placeholder="Active Directory de l’entreprise"
                    value={form.display_name}
                    onChange={(e) => updateForm({ display_name: e.target.value })}
                    required
                  />
                </label>
                <label className="cc-wizard-field">
                  <span>Slug unique</span>
                  <input
                    className="cc-input font-mono"
                    data-testid="ldap-slug-input"
                    placeholder="corp-ad"
                    value={form.slug}
                    onChange={(e) => updateForm({ slug: e.target.value })}
                    disabled={Boolean(form.editingId)}
                    required={!form.editingId}
                  />
                </label>
                <label className="cc-wizard-field">
                  <span>URL LDAP</span>
                  <input
                    type="url"
                    className="cc-input font-mono"
                    data-testid="ldap-url-input"
                    value={form.url}
                    onChange={(e) => updateForm({ url: e.target.value })}
                    required
                  />
                </label>
                <label className="cc-wizard-field">
                  <span>Mode TLS</span>
                  <select
                    className="cc-input"
                    data-testid="ldap-tls-mode-select"
                    value={form.tls_mode}
                    onChange={(e) => updateForm({ tls_mode: e.target.value as LdapTlsMode })}
                  >
                    <option value="ldaps">LDAPS (ldaps://, recommandé)</option>
                    <option value="starttls">StartTLS (ldap:// + TLS)</option>
                    <option value="insecure_dev_only">Développement uniquement (ldap:// en clair)</option>
                  </select>
                </label>
                {form.tls_mode === "insecure_dev_only" && (
                  <p className="cc-wizard-warning" role="alert">
                    <AlertTriangle size={14} aria-hidden="true" />
                    Les identifiants transitent en clair dans ce mode. Utilisez LDAPS ou StartTLS en production.
                  </p>
                )}
                <details className="cc-wizard-advanced">
                  <summary>Certificat TLS privé</summary>
                  <div>
                    <label className="cc-wizard-field">
                      <span>Certificat racine de l’autorité interne (PEM)</span>
                      <textarea
                        className="cc-input font-mono"
                        rows={3}
                        placeholder="-----BEGIN CERTIFICATE-----"
                        value={form.ca_cert_pem}
                        onChange={(e) => updateForm({ ca_cert_pem: e.target.value })}
                      />
                    </label>
                  </div>
                </details>
              </>
            ),
          },
          {
            label: "Compte et recherche",
            heading: "Configurer le compte de service et la recherche",
            help: <>Le compte de service effectue les recherches dans l’annuaire. Le filtre doit contenir <code>{"{username}"}</code>, qui est échappé lors de la recherche (RFC 4515).</>,
            fields: (
              <>
                <label className="cc-wizard-field">
                  <span>DN du compte de service</span>
                  <input
                    className="cc-input font-mono"
                    data-testid="ldap-bind-dn-input"
                    placeholder="cn=ephor-svc,ou=service,dc=corp,dc=local"
                    value={form.bind_dn}
                    onChange={(e) => updateForm({ bind_dn: e.target.value })}
                    required
                  />
                </label>
                <div className="cc-wizard-field">
                  <label htmlFor="ldap-bind-password">Mot de passe du compte de service</label>
                  <input
                    id="ldap-bind-password"
                    type="password"
                    autoComplete="new-password"
                    className="cc-input"
                    data-testid="ldap-bind-password-input"
                    aria-describedby="ldap-bind-password-hint"
                    value={form.bind_password}
                    onChange={(e) => updateForm({ bind_password: e.target.value })}
                    required={!form.editingId}
                  />
                  <small id="ldap-bind-password-hint" className="cc-wizard-hint">
                    {form.editingId ? "Laissez vide pour conserver le mot de passe actuel." : "Le mot de passe est chiffré à l’enregistrement."}
                  </small>
                </div>
                <label className="cc-wizard-field">
                  <span>Base DN des utilisateurs</span>
                  <input
                    className="cc-input font-mono"
                    data-testid="ldap-user-base-dn-input"
                    placeholder="ou=people,dc=corp,dc=local"
                    value={form.user_base_dn}
                    onChange={(e) => updateForm({ user_base_dn: e.target.value })}
                    required
                  />
                </label>
                <label className="cc-wizard-field">
                  <span>Filtre de recherche des utilisateurs</span>
                  <input
                    className="cc-input font-mono"
                    data-testid="ldap-user-filter-input"
                    value={form.user_filter_template}
                    onChange={(e) => updateForm({ user_filter_template: e.target.value })}
                    required
                  />
                </label>
                <details className="cc-wizard-advanced">
                  <summary>Attributs des utilisateurs</summary>
                  <div>
                    <label className="cc-wizard-field">
                      <span>Identifiant immuable</span>
                      <input
                        className="cc-input font-mono"
                        value={form.uid_attribute}
                        onChange={(e) => updateForm({ uid_attribute: e.target.value })}
                      />
                    </label>
                    <label className="cc-wizard-field">
                      <span>Adresse e-mail</span>
                      <input
                        className="cc-input font-mono"
                        value={form.email_attribute}
                        onChange={(e) => updateForm({ email_attribute: e.target.value })}
                      />
                    </label>
                    <label className="cc-wizard-field">
                      <span>Nom complet</span>
                      <input
                        className="cc-input font-mono"
                        value={form.display_name_attribute}
                        onChange={(e) => updateForm({ display_name_attribute: e.target.value })}
                      />
                    </label>
                  </div>
                </details>
              </>
            ),
          },
          {
            label: "Groupes et options",
            heading: "Définir les groupes et l’activation",
            help: "Les équipes et rôles dérivés des groupes de l’annuaire sont resynchronisés à chaque connexion LDAP.",
            fields: (
              <>
                <div className="cc-wizard-mappings">
                  <h4>Correspondance des groupes</h4>
                  {form.group_mappings.length === 0 && (
                    <p className="cc-wizard-hint">Aucune règle. Associez un groupe à une équipe ou à un rôle si nécessaire.</p>
                  )}
                  {form.group_mappings.map((row, idx) => (
                    <fieldset className="cc-wizard-mapping" key={idx}>
                      <legend className="sr-only">Règle {idx + 1}</legend>
                      <label className="cc-wizard-field">
                        <span>Groupe LDAP</span>
                        <input
                          className="cc-input font-mono"
                          placeholder="CN=AppSec,OU=Groups,DC=corp,DC=local"
                          value={row.ldap_group}
                          onChange={(e) => updateGroupMappingRow(idx, { ldap_group: e.target.value })}
                          required
                        />
                      </label>
                      <label className="cc-wizard-field">
                        <span>Équipe</span>
                        <select
                          className="cc-input"
                          value={row.team_slug}
                          onChange={(e) => updateGroupMappingRow(idx, { team_slug: e.target.value })}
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
                          value={row.organization_role}
                          onChange={(e) => updateGroupMappingRow(idx, { organization_role: e.target.value as RbacRole | "" })}
                        >
                          <option value="">Aucun rôle</option>
                          <option value="viewer">Viewer</option>
                          <option value="developer">Developer</option>
                          <option value="security_lead">SecurityLead</option>
                          <option value="admin">Admin</option>
                        </select>
                      </label>
                      <button
                        type="button"
                        className="cc-btn"
                        onClick={() => removeGroupMappingRow(idx)}
                        aria-label={`Retirer la règle ${idx + 1}`}
                      >
                        <Trash2 size={13} aria-hidden="true" />
                      </button>
                    </fieldset>
                  ))}
                  <button type="button" className="cc-btn" data-testid="ldap-add-mapping-btn" onClick={addGroupMappingRow}>
                    <Plus size={12} /> Ajouter une règle
                  </button>
                </div>
                <details className="cc-wizard-advanced">
                  <summary>Paramètres de recherche des groupes</summary>
                  <div>
                    <label className="cc-wizard-field">
                      <span>Attribut des groupes</span>
                      <input
                        className="cc-input font-mono"
                        value={form.group_attribute}
                        onChange={(e) => updateForm({ group_attribute: e.target.value })}
                      />
                    </label>
                    <label className="cc-wizard-field">
                      <span>Base DN des groupes (facultatif)</span>
                      <input
                        className="cc-input font-mono"
                        placeholder="ou=groups,dc=corp,dc=local"
                        value={form.group_base_dn}
                        onChange={(e) => updateForm({ group_base_dn: e.target.value })}
                      />
                    </label>
                    <label className="cc-wizard-field">
                      <span>Filtre de recherche des groupes (facultatif)</span>
                      <input
                        className="cc-input font-mono"
                        placeholder="(|(member={dn})(memberUid={username}))"
                        value={form.group_filter}
                        onChange={(e) => updateForm({ group_filter: e.target.value })}
                      />
                    </label>
                  </div>
                </details>
                <label className="cc-wizard-check">
                  <input
                    type="checkbox"
                    data-testid="ldap-enabled-checkbox"
                    checked={form.enabled}
                    onChange={(e) => updateForm({ enabled: e.target.checked })}
                  />
                  Activer cet annuaire pour la connexion
                </label>
              </>
            ),
          },
        ]}
      />
      {configuredDirectories}
      <ConfirmDialog
        open={Boolean(providerToDelete)}
        title="Supprimer l’annuaire LDAP / AD ?"
        description={
          providerToDelete ? (
            <>
              L’annuaire <strong>{providerToDelete.display_name}</strong> (
              <code className="font-mono">{providerToDelete.slug}</code>) et le mot de passe
              chiffré du compte de service seront supprimés. Les utilisateurs ne pourront plus se
              connecter via cet annuaire.
            </>
          ) : null
        }
        confirmLabel="Supprimer"
        pendingLabel="Suppression…"
        pending={deleteMutation.isPending}
        onCancel={() => setProviderToDelete(null)}
        onConfirm={() => {
          if (providerToDelete) deleteMutation.mutate(providerToDelete.id);
        }}
      />
    </div>
  );
}
