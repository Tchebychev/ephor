import { ApiClientError, getCsrfToken } from "./client";
import type {
  ApiErrorBody,
  AuthMethod,
  ConnectionTestResponse,
  RbacRole,
} from "../types/domain";

export interface GroupMappingRule {
  idp_group: string;
  team_slug?: string | null;
  org_role?: RbacRole | null;
}

export interface OidcProviderResponse {
  id: string;
  organization_id: string;
  slug: string;
  display_name: string;
  issuer_url: string;
  client_id: string;
  has_client_secret: boolean;
  scopes: string[];
  groups_claim: string;
  pinned_jwks_enabled: boolean;
  pinned_jwks_json?: Record<string, unknown> | null;
  group_mappings: GroupMappingRule[];
  enabled: boolean;
  callback_path: string;
  created_at: string;
  updated_at: string;
}

export interface PublicAuthProvider {
  slug: string;
  display_name: string;
  provider_type: AuthMethod;
  organization_slug: string;
  login_url: string;
}

export interface CreateOidcProviderRequest {
  slug: string;
  display_name: string;
  issuer_url: string;
  client_id: string;
  client_secret?: string | null;
  scopes?: string[] | null;
  groups_claim?: string | null;
  pinned_jwks_json?: Record<string, unknown> | null;
  group_mappings: GroupMappingRule[];
  enabled: boolean;
  verify_connection?: boolean;
}

export interface UpdateOidcProviderRequest {
  display_name?: string | null;
  issuer_url?: string | null;
  client_id?: string | null;
  client_secret?: string | null;
  clear_client_secret?: boolean;
  scopes?: string[] | null;
  groups_claim?: string | null;
  pinned_jwks_json?: Record<string, unknown> | null;
  clear_pinned_jwks?: boolean;
  group_mappings?: GroupMappingRule[] | null;
  enabled?: boolean | null;
  verify_connection?: boolean;
}

const MUTATING = new Set(["POST", "PUT", "PATCH", "DELETE"]);

async function oidcRequest<T>(
  path: string,
  options: { method?: string; body?: unknown; voidResponse?: boolean } = {},
): Promise<T> {
  const method = (options.method ?? "GET").toUpperCase();
  const headers: Record<string, string> = {
    Accept: "application/json",
  };
  if (options.body !== undefined) {
    headers["Content-Type"] = "application/json";
  }
  const csrf = getCsrfToken();
  if (MUTATING.has(method) && csrf) {
    headers["X-CSRF-Token"] = csrf;
  }

  const response = await fetch(path, {
    method,
    credentials: "include",
    headers,
    body: options.body !== undefined ? JSON.stringify(options.body) : undefined,
  });

  if (!response.ok) {
    let code = `http_${response.status}`;
    let message = response.statusText || "Request failed";
    try {
      const errBody = (await response.json()) as Partial<ApiErrorBody>;
      if (typeof errBody.error === "string") code = errBody.error;
      if (typeof errBody.message === "string") message = errBody.message;
    } catch {
      // Ignore non-JSON error payloads.
    }
    throw new ApiClientError(response.status, code, message);
  }

  if (options.voidResponse || response.status === 204) {
    return undefined as T;
  }

  return (await response.json()) as T;
}

export const oidcApi = {
  listPublicProviders(): Promise<PublicAuthProvider[]> {
    return oidcRequest<PublicAuthProvider[]>("/api/v1/auth/providers");
  },

  listProviders(org: string): Promise<OidcProviderResponse[]> {
    return oidcRequest<OidcProviderResponse[]>(
      `/api/v1/organizations/${encodeURIComponent(org)}/auth/oidc`,
    );
  },

  createProvider(
    org: string,
    payload: CreateOidcProviderRequest,
  ): Promise<OidcProviderResponse> {
    return oidcRequest<OidcProviderResponse>(
      `/api/v1/organizations/${encodeURIComponent(org)}/auth/oidc`,
      { method: "POST", body: payload },
    );
  },

  updateProvider(
    org: string,
    providerSlugOrId: string,
    payload: UpdateOidcProviderRequest,
  ): Promise<OidcProviderResponse> {
    return oidcRequest<OidcProviderResponse>(
      `/api/v1/organizations/${encodeURIComponent(org)}/auth/oidc/${encodeURIComponent(providerSlugOrId)}`,
      { method: "PUT", body: payload },
    );
  },

  deleteProvider(org: string, providerSlugOrId: string): Promise<void> {
    return oidcRequest<void>(
      `/api/v1/organizations/${encodeURIComponent(org)}/auth/oidc/${encodeURIComponent(providerSlugOrId)}`,
      { method: "DELETE", voidResponse: true },
    );
  },

  testProvider(org: string, providerSlugOrId: string): Promise<ConnectionTestResponse> {
    return oidcRequest<ConnectionTestResponse>(
      `/api/v1/organizations/${encodeURIComponent(org)}/auth/oidc/${encodeURIComponent(providerSlugOrId)}/test`,
      { method: "POST" },
    );
  },
};
