-- Authentication, RBAC memberships, PostgreSQL sessions, scoped/personal API tokens,
-- retention-aware append-only audit logs, and rotatable AEAD encrypted secrets.

CREATE TABLE users (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    email TEXT NOT NULL UNIQUE CHECK (email = lower(email)),
    display_name TEXT NOT NULL,
    password_hash TEXT,
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    is_break_glass BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE UNIQUE INDEX idx_users_email_lower
    ON users (lower(email));

CREATE TABLE user_identities (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    provider_type TEXT NOT NULL CHECK (provider_type IN ('local', 'oidc', 'ldap')),
    provider_id TEXT NOT NULL,
    subject TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (provider_id, subject)
);

CREATE INDEX idx_user_identities_user_id
    ON user_identities (user_id);

CREATE TABLE organization_members (
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    role TEXT NOT NULL CHECK (role IN ('admin', 'security_lead', 'developer', 'viewer')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (organization_id, user_id)
);

CREATE INDEX idx_organization_members_user_id
    ON organization_members (user_id);

CREATE TABLE team_members (
    team_id UUID NOT NULL REFERENCES teams(id) ON DELETE CASCADE,
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (team_id, user_id)
);

CREATE INDEX idx_team_members_user_id
    ON team_members (user_id);

CREATE TABLE project_members (
    project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    role TEXT NOT NULL CHECK (role IN ('admin', 'security_lead', 'developer', 'viewer')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (project_id, user_id)
);

CREATE INDEX idx_project_members_user_id
    ON project_members (user_id);

CREATE TABLE sessions (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash TEXT NOT NULL UNIQUE CHECK (char_length(token_hash) = 64),
    csrf_token TEXT NOT NULL,
    auth_method TEXT NOT NULL DEFAULT 'local' CHECK (auth_method IN ('local', 'oidc', 'ldap')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    sliding_expires_at TIMESTAMPTZ NOT NULL,
    absolute_expires_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ
);

CREATE INDEX idx_sessions_user_id
    ON sessions (user_id);

CREATE INDEX idx_sessions_retention_expiry
    ON sessions (sliding_expires_at, absolute_expires_at, revoked_at);

CREATE TABLE api_tokens (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    project_id UUID REFERENCES projects(id) ON DELETE CASCADE,
    owner_user_id UUID REFERENCES users(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    token_prefix TEXT NOT NULL CHECK (char_length(token_prefix) = 8),
    token_hash TEXT NOT NULL UNIQUE CHECK (char_length(token_hash) = 64),
    permissions TEXT[] NOT NULL DEFAULT ARRAY['scans:write', 'scans:read']::TEXT[],
    created_by UUID REFERENCES users(id) ON DELETE SET NULL,
    expires_at TIMESTAMPTZ,
    last_used_at TIMESTAMPTZ,
    revoked_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT api_tokens_scope_exclusivity_check
        CHECK (NOT (project_id IS NOT NULL AND owner_user_id IS NOT NULL)),
    CONSTRAINT api_tokens_permissions_check
        CHECK (
            cardinality(permissions) > 0
            AND array_position(permissions, NULL) IS NULL
            AND permissions <@ ARRAY['scans:write', 'scans:read', 'alerts:read']::TEXT[]
        )
);

CREATE INDEX idx_api_tokens_organization_id
    ON api_tokens (organization_id);

CREATE INDEX idx_api_tokens_project_id
    ON api_tokens (project_id)
    WHERE project_id IS NOT NULL;

CREATE INDEX idx_api_tokens_owner_user_id
    ON api_tokens (organization_id, owner_user_id)
    WHERE owner_user_id IS NOT NULL;

CREATE INDEX idx_api_tokens_revoked_retention
    ON api_tokens (organization_id, revoked_at)
    WHERE revoked_at IS NOT NULL;

CREATE TABLE audit_logs (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE RESTRICT,
    actor_user_id UUID REFERENCES users(id) ON DELETE RESTRICT,
    actor_label TEXT NOT NULL,
    action TEXT NOT NULL,
    target_type TEXT NOT NULL,
    target_id TEXT,
    metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_audit_logs_org_created_at
    ON audit_logs (organization_id, created_at DESC, id DESC);

CREATE INDEX idx_audit_logs_org_action
    ON audit_logs (organization_id, action, created_at DESC);

-- Preserve strict append-only immutability for normal operations while permitting the
-- advisory-locked retention worker to prune expired rows inside a single transaction via
-- `SELECT set_config('ephor.audit_retention_purge', 'on', true)`. UPDATE is always forbidden.
CREATE FUNCTION prevent_audit_log_mutation() RETURNS TRIGGER AS $$
BEGIN
    IF TG_OP = 'DELETE'
       AND current_setting('ephor.audit_retention_purge', true) = 'on'
    THEN
        RETURN OLD;
    END IF;
    RAISE EXCEPTION 'audit_logs is append-only; % is not permitted', TG_OP;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER trg_audit_logs_append_only
    BEFORE UPDATE OR DELETE ON audit_logs
    FOR EACH ROW
    EXECUTE FUNCTION prevent_audit_log_mutation();

-- Rotatable AEAD AES-256-GCM encrypted integration secrets storage.
CREATE TABLE encrypted_secrets (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    purpose TEXT NOT NULL CHECK (char_length(btrim(purpose)) > 0),
    key_id TEXT NOT NULL CHECK (char_length(btrim(key_id)) > 0),
    nonce BYTEA NOT NULL CHECK (octet_length(nonce) = 12),
    ciphertext BYTEA NOT NULL CHECK (octet_length(ciphertext) >= 16),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_encrypted_secrets_key_id
    ON encrypted_secrets (key_id, id);

CREATE INDEX idx_encrypted_secrets_org_purpose
    ON encrypted_secrets (organization_id, purpose);
