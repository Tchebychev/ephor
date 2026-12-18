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
    return null;
  }

  const showLocalDivider = authModes.local_auth_enabled || authModes.break_glass_enabled;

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

      {showLocalDivider && (
        <div
          style={{
            display: "flex",
            alignItems: "center",
            gap: 10,
            margin: "6px 0 2px",
            fontSize: 11,
            color: "var(--text-dim)",
          }}
        >
          <span style={{ flex: 1, height: 1, background: "var(--border-subtle)" }} />
          <span>ou compte local</span>
          <span style={{ flex: 1, height: 1, background: "var(--border-subtle)" }} />
        </div>
      )}
    </div>
  );
}
