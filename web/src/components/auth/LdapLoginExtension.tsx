import { useEffect, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { Server } from "lucide-react";

import { api, ApiClientError } from "../../api/client";
import type { AuthExtensionProps } from "../../extensions/registry";

export function LdapLoginExtension({ onAuthenticated }: AuthExtensionProps) {
  const [selectedSlug, setSelectedSlug] = useState<string>("");
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  const providersQuery = useQuery({
    queryKey: ["public-ldap-providers"],
    queryFn: () => api.listPublicLdapProviders(),
  });

  const providers = providersQuery.data ?? [];

  useEffect(() => {
    if (!selectedSlug && providers.length > 0) {
      setSelectedSlug(providers[0].slug);
    }
  }, [providers, selectedSlug]);

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (!selectedSlug) {
      setError("Aucun annuaire LDAP disponible.");
      return;
    }
    setError(null);
    setSubmitting(true);
    try {
      const me = await api.loginLdap(selectedSlug, {
        username: username.trim(),
        password,
      });
      onAuthenticated(me);
    } catch (err) {
      if (err instanceof ApiClientError) {
        setError(err.message);
      } else {
        setError("Erreur réseau lors de l'authentification LDAP.");
      }
    } finally {
      setSubmitting(false);
    }
  }

  if (providersQuery.isLoading) {
    return (
      <div style={{ fontSize: 12, color: "var(--text-muted)", padding: "8px 0" }}>
        Chargement des annuaires LDAP…
      </div>
    );
  }

  if (providers.length === 0) {
    return (
      <div style={{ fontSize: 12, color: "var(--text-muted)", padding: "8px 0" }}>
        Aucun annuaire LDAP actif n&apos;est configuré.
      </div>
    );
  }

  const activeProvider = providers.find((p) => p.slug === selectedSlug) ?? providers[0];

  return (
    <form
      data-testid="ldap-login-form"
      onSubmit={(e) => void handleSubmit(e)}
      style={{ display: "flex", flexDirection: "column", gap: 12 }}
    >
      {providers.length > 1 ? (
        <label style={{ display: "flex", flexDirection: "column", gap: 5, fontSize: 12 }}>
          <span style={{ color: "var(--text-muted)", fontWeight: 600 }}>Annuaire LDAP / AD</span>
          <select
            className="cc-input"
            data-testid="ldap-provider-select"
            value={activeProvider.slug}
            onChange={(e) => setSelectedSlug(e.target.value)}
            disabled={submitting}
          >
            {providers.map((p) => (
              <option key={p.slug} value={p.slug}>
                {p.display_name} ({p.organization_slug})
              </option>
            ))}
          </select>
        </label>
      ) : (
        <div
          style={{
            display: "flex",
            alignItems: "center",
            gap: 8,
            fontSize: 12,
            color: "var(--text-secondary)",
            background: "rgba(37, 99, 235, 0.1)",
            border: "1px solid var(--border-subtle)",
            borderRadius: 6,
            padding: "6px 9px",
          }}
        >
          <Server size={13} style={{ color: "var(--accent-border)" }} />
          <span>{activeProvider.display_name}</span>
        </div>
      )}

      <label style={{ display: "flex", flexDirection: "column", gap: 5, fontSize: 12 }}>
        <span style={{ color: "var(--text-muted)", fontWeight: 600 }}>
          Identifiant LDAP (uid, sAMAccountName ou email)
        </span>
        <input
          type="text"
          name="ldap-username"
          autoComplete="username"
          className="cc-input"
          data-testid="ldap-username-input"
          placeholder="j.dupont ou j.dupont@corp.local"
          value={username}
          onChange={(e) => setUsername(e.target.value)}
          required
          disabled={submitting}
        />
      </label>

      <label style={{ display: "flex", flexDirection: "column", gap: 5, fontSize: 12 }}>
        <span style={{ color: "var(--text-muted)", fontWeight: 600 }}>Mot de passe</span>
        <input
          type="password"
          name="ldap-password"
          autoComplete="current-password"
          className="cc-input"
          data-testid="ldap-password-input"
          placeholder="••••••••••••"
          value={password}
          onChange={(e) => setPassword(e.target.value)}
          required
          disabled={submitting}
        />
      </label>

      {error && (
        <div
          role="alert"
          data-testid="ldap-login-error"
          style={{
            fontSize: 12,
            color: "#fca5a5",
            background: "rgba(239, 68, 68, 0.14)",
            border: "1px solid rgba(239, 68, 68, 0.35)",
            borderRadius: 6,
            padding: "7px 10px",
          }}
        >
          {error}
        </div>
      )}

      <button
        type="submit"
        className="cc-btn cc-btn-primary"
        data-testid="ldap-submit-btn"
        disabled={submitting}
        style={{ padding: "9px 14px", marginTop: 4, fontSize: 13 }}
      >
        <Server size={14} />
        {submitting ? "Connexion LDAP…" : "Se connecter via LDAP"}
      </button>
    </form>
  );
}
