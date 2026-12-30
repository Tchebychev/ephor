-- Enterprise SSO (OIDC providers, HA PKCE/state storage, synced group memberships,
-- shared CI OIDC jti anti-replay table) and LDAP / Active Directory authentication.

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

-- Tracks team memberships and organization roles managed by an OIDC provider so logins
-- revoke removed IdP groups without overwriting manually assigned access.
CREATE TABLE oidc_synced_team_memberships (
    provider_id UUID NOT NULL REFERENCES oidc_providers(id) ON DELETE CASCADE,
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    team_id UUID NOT NULL REFERENCES teams(id) ON DELETE CASCADE,
    synced_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (provider_id, user_id, team_id)
);

CREATE TABLE oidc_synced_org_roles (
    provider_id UUID NOT NULL REFERENCES oidc_providers(id) ON DELETE CASCADE,
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    synced_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (provider_id, user_id, organization_id)
);

-- Shared CI OIDC JWT ID (jti) anti-replay cache used by GitHub Actions and GitLab CI.
CREATE TABLE oidc_jti_replay (
    jti TEXT PRIMARY KEY,
    issuer TEXT NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    seen_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_oidc_jti_replay_expires_at
    ON oidc_jti_replay (expires_at);

CREATE TABLE ldap_providers (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    slug TEXT NOT NULL UNIQUE,
    display_name TEXT NOT NULL,
    url TEXT NOT NULL,
    tls_mode TEXT NOT NULL DEFAULT 'ldaps'
        CHECK (tls_mode IN ('ldaps', 'starttls', 'insecure_dev_only')),
    ca_cert_pem TEXT,
    bind_dn TEXT NOT NULL,
    bind_password_secret_id UUID NOT NULL
        REFERENCES encrypted_secrets(id) ON DELETE RESTRICT DEFERRABLE INITIALLY DEFERRED,
    user_base_dn TEXT NOT NULL,
    user_filter_template TEXT NOT NULL
        DEFAULT '(|(uid={username})(sAMAccountName={username})(mail={username}))',
    uid_attribute TEXT NOT NULL DEFAULT 'objectGUID',
    email_attribute TEXT NOT NULL DEFAULT 'mail',
    display_name_attribute TEXT NOT NULL DEFAULT 'displayName',
    group_attribute TEXT NOT NULL DEFAULT 'memberOf',
    group_base_dn TEXT,
    group_filter TEXT,
    group_mappings_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_ldap_providers_organization_id
    ON ldap_providers (organization_id);

CREATE INDEX idx_ldap_providers_enabled
    ON ldap_providers (enabled)
    WHERE enabled = TRUE;

-- Tracks team memberships and organization roles granted by an LDAP provider so removed
-- directory groups are revoked cleanly on subsequent logins.
CREATE TABLE ldap_synced_team_memberships (
    provider_id UUID NOT NULL REFERENCES ldap_providers(id) ON DELETE CASCADE,
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    team_id UUID NOT NULL REFERENCES teams(id) ON DELETE CASCADE,
    synced_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (provider_id, user_id, team_id)
);

CREATE TABLE ldap_synced_org_roles (
    provider_id UUID NOT NULL REFERENCES ldap_providers(id) ON DELETE CASCADE,
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    synced_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (provider_id, user_id, organization_id)
);
