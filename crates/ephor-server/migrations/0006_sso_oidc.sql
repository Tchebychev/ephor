-- OIDC SSO providers, encrypted client secret references, and HA PostgreSQL PKCE/state storage (#59).

CREATE TABLE oidc_providers (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    slug TEXT NOT NULL UNIQUE,
    display_name TEXT NOT NULL CHECK (char_length(btrim(display_name)) > 0),
    issuer_url TEXT NOT NULL CHECK (char_length(btrim(issuer_url)) > 0),
    client_id TEXT NOT NULL CHECK (char_length(btrim(client_id)) > 0),
    client_secret_secret_id UUID REFERENCES encrypted_secrets(id) ON DELETE SET NULL,
    scopes TEXT NOT NULL DEFAULT 'openid profile email groups',
    groups_claim TEXT NOT NULL DEFAULT 'groups',
    pinned_jwks_json JSONB,
    group_mappings_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_oidc_providers_organization_id
    ON oidc_providers (organization_id);

CREATE INDEX idx_oidc_providers_enabled
    ON oidc_providers (enabled)
    WHERE enabled = TRUE;

CREATE TABLE oidc_auth_states (
    state_hash TEXT PRIMARY KEY CHECK (char_length(state_hash) = 64),
    provider_id UUID NOT NULL REFERENCES oidc_providers(id) ON DELETE CASCADE,
    pkce_verifier_enc BYTEA NOT NULL,
    nonce TEXT NOT NULL CHECK (char_length(nonce) > 0),
    redirect_to TEXT,
    expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_oidc_auth_states_expires_at
    ON oidc_auth_states (expires_at);
