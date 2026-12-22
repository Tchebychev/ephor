import { useQuery } from "@tanstack/react-query";
import { LogIn } from "lucide-react";

import { oidcApi } from "../../api/oidc";
import type { AuthExtensionProps } from "../../extensions/registry";

export function OidcLoginButtons({ authModes }: AuthExtensionProps) {
  const providersQuery = useQuery({
    queryKey: ["public-auth-providers"],
    queryFn: () => oidcApi.listPublicProviders(),
    enabled: authModes.oidc_enabled,
  });

  const oidcProviders = (providersQuery.data ?? []).filter(
    (p) => p.provider_type === "oidc",
  );

  if (oidcProviders.length === 0) {
    return (
      <div style={{ fontSize: 12.5, color: "var(--text-muted)", textAlign: "center", padding: 8 }}>
        {providersQuery.isLoading
          ? "Chargement des fournisseurs SSO…"
          : "Aucun fournisseur OIDC actif."}
      </div>
    );
  }

  function startOidcLogin(loginUrl: string) {
    const currentPath =
      window.location.pathname && window.location.pathname !== "/login"
        ? window.location.pathname
        : "/";
    const separator = loginUrl.includes("?") ? "&" : "?";
    window.location.assign(
      `${loginUrl}${separator}redirect_to=${encodeURIComponent(currentPath)}`,
    );
  }

  return (
    <div
      data-testid="oidc-login-providers"
      style={{ display: "flex", flexDirection: "column", gap: 8 }}
    >
      {oidcProviders.map((provider) => (
        <button
          key={provider.slug}
          type="button"
          className="cc-btn cc-btn-primary"
          data-testid={`oidc-login-btn-${provider.slug}`}
          onClick={() => startOidcLogin(provider.login_url)}
          style={{
            width: "100%",
            justifyContent: "center",
            padding: "9px 14px",
            fontSize: 13,
          }}
        >
          <LogIn size={14} />
          Se connecter avec {provider.display_name}
        </button>
      ))}
    </div>
  );
}
