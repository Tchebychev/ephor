import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { Lock, Moon, ShieldCheck, Sun } from "lucide-react";

import { api, ApiClientError } from "../api/client";
import { AUTH_PROVIDER_EXTENSIONS } from "../extensions/registry";
import type { AuthMeResponse } from "../types/domain";

export interface LoginPageProps {
  onAuthenticated: (me: AuthMeResponse) => void;
  theme: "dark" | "light";
  onToggleTheme: () => void;
}

export function LoginPage({ onAuthenticated, theme, onToggleTheme }: LoginPageProps) {
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);
  const [selectedTab, setSelectedTab] = useState<string>("local");

  const authModesQuery = useQuery({
    queryKey: ["auth-modes"],
    queryFn: () => api.getAuthModes(),
  });

  const authModes = authModesQuery.data ?? {
    local_auth_enabled: true,
    break_glass_enabled: true,
    oidc_enabled: false,
    ldap_enabled: false,
  };

  const activeExtensions = AUTH_PROVIDER_EXTENSIONS.filter((ext) => ext.isEnabled(authModes));
  const showLocalForm = authModes.local_auth_enabled || authModes.break_glass_enabled;

  // Separate button-style SSO extensions (e.g. OIDC) from credential-form tab extensions (e.g. LDAP)
  // while keeping all registered AUTH_PROVIDER_EXTENSIONS composable alongside Local.
  const tabIds: { id: string; label: string }[] = [
    ...(showLocalForm ? [{ id: "local", label: "Local" }] : []),
    ...activeExtensions.map((ext) => ({ id: ext.id, label: ext.label })),
  ];
  const effectiveTab =
    tabIds.some((t) => t.id === selectedTab)
      ? selectedTab
      : (tabIds[0]?.id ?? "local");
  const activeExtForTab = activeExtensions.find((ext) => ext.id === effectiveTab) ?? null;

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setSubmitting(true);
    try {
      const me = await api.login({ email: email.trim(), password });
      onAuthenticated(me);
    } catch (err) {
      if (err instanceof ApiClientError) {
        setError(err.message);
      } else {
        setError("Erreur réseau lors de la connexion.");
      }
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div
      data-testid="login-page"
      style={{
        minHeight: "100vh",
        display: "flex",
        flexDirection: "column",
        alignItems: "center",
        justifyContent: "center",
        padding: 24,
        background: "var(--bg-canvas)",
      }}
    >
      <div
        style={{
          position: "fixed",
          top: 16,
          right: 16,
        }}
      >
        <button
          type="button"
          className="cc-btn"
          data-testid="login-theme-toggle"
          onClick={onToggleTheme}
          title={theme === "dark" ? "Passer en thème clair" : "Passer en thème sombre"}
        >
          {theme === "dark" ? <Sun size={14} /> : <Moon size={14} />}
          {theme === "dark" ? "Clair" : "Sombre"}
        </button>
      </div>

      <div
        className="cc-card"
        style={{
          width: "100%",
          maxWidth: 400,
          padding: 26,
          background: "var(--bg-rail)",
          borderColor: "var(--border-strong)",
          boxShadow: "0 18px 40px rgba(0, 0, 0, 0.28)",
        }}
      >
        <div style={{ display: "flex", alignItems: "center", gap: 10, marginBottom: 18 }}>
          <div
            style={{
              width: 36,
              height: 36,
              borderRadius: 9,
              background: "rgba(37, 99, 235, 0.16)",
              border: "1px solid var(--accent-border)",
              display: "flex",
              alignItems: "center",
              justifyContent: "center",
            }}
          >
            <ShieldCheck size={20} style={{ color: "var(--accent-border)" }} />
          </div>
          <div>
            <h1 style={{ margin: 0, fontSize: 18, fontWeight: 700, color: "var(--text-strong)" }}>
              ephor Server
            </h1>
            <div style={{ fontSize: 12, color: "var(--text-muted)" }}>
              Command Center AppSec · SAST / SCA / Secrets
            </div>
          </div>
        </div>

        {/* Mode switcher tabs when external providers (SSO #59 / LDAP #60) coexist with Local */}
        {tabIds.length > 1 && (
          <div
            role="tablist"
            data-testid="login-mode-tabs"
            style={{
              display: "flex",
              gap: 6,
              marginBottom: 16,
              padding: 4,
              background: "var(--bg-canvas)",
              border: "1px solid var(--border-subtle)",
              borderRadius: 8,
            }}
          >
            {tabIds.map((tab) => {
              const isSelected = effectiveTab === tab.id;
              return (
                <button
                  key={tab.id}
                  type="button"
                  role="tab"
                  aria-selected={isSelected}
                  data-testid={`login-tab-${tab.id}`}
                  className={`cc-chip ${isSelected ? "cc-chip-active" : ""}`}
                  onClick={() => {
                    setSelectedTab(tab.id);
                    setError(null);
                  }}
                  style={{ flex: 1, justifyContent: "center" }}
                >
                  {tab.label}
                </button>
              );
            })}
          </div>
        )}

        {activeExtForTab && (
          <div style={{ marginBottom: 4 }}>
            <activeExtForTab.component
              authModes={authModes}
              onAuthenticated={onAuthenticated}
            />
          </div>
        )}

        {showLocalForm && effectiveTab === "local" && (
          <form onSubmit={(e) => void handleSubmit(e)} style={{ display: "flex", flexDirection: "column", gap: 12 }}>
            {!authModes.local_auth_enabled && authModes.break_glass_enabled && (
              <div
                style={{
                  fontSize: 11.5,
                  color: "var(--sev-medium-fg)",
                  background: "var(--sev-medium-bg)",
                  border: "1px solid var(--sev-medium-bd)",
                  borderRadius: 6,
                  padding: "6px 9px",
                }}
              >
                Authentification locale restreinte aux comptes break-glass.
              </div>
            )}

            <label style={{ display: "flex", flexDirection: "column", gap: 5, fontSize: 12 }}>
              <span style={{ color: "var(--text-muted)", fontWeight: 600 }}>Email</span>
              <input
                type="email"
                name="email"
                autoComplete="username"
                className="cc-input"
                data-testid="login-email-input"
                placeholder="admin@ephor.local"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                required
                disabled={submitting}
              />
            </label>

            <label style={{ display: "flex", flexDirection: "column", gap: 5, fontSize: 12 }}>
              <span style={{ color: "var(--text-muted)", fontWeight: 600 }}>Mot de passe</span>
              <input
                type="password"
                name="password"
                autoComplete="current-password"
                className="cc-input"
                data-testid="login-password-input"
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
                data-testid="login-error"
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
              data-testid="login-submit-btn"
              disabled={submitting}
              style={{ padding: "9px 14px", marginTop: 4, fontSize: 13 }}
            >
              <Lock size={14} />
              {submitting ? "Connexion…" : "Se connecter"}
            </button>
          </form>
        )}

        <div
          style={{
            marginTop: 18,
            paddingTop: 12,
            borderTop: "1px solid var(--border-subtle)",
            fontSize: 11,
            color: "var(--text-dim)",
            display: "flex",
            justifyContent: "space-between",
          }}
        >
          <span>Session cookie HttpOnly</span>
          <span>100% self-hosted · Zéro CDN</span>
        </div>
      </div>
    </div>
  );
}
