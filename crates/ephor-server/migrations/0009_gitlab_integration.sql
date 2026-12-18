-- GitLab (gitlab.com & Self-Managed CE/EE) integration, project links, idempotent MR notes,
-- and shared OIDC CI jti anti-replay table (#62).

CREATE TABLE gitlab_connections (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    display_name TEXT NOT NULL CHECK (char_length(btrim(display_name)) > 0),
    base_url TEXT NOT NULL DEFAULT 'https://gitlab.com' CHECK (char_length(btrim(base_url)) > 0),
    auth_kind TEXT NOT NULL CHECK (auth_kind IN ('project_token', 'group_token', 'service_account')),
    token_secret_id UUID NOT NULL REFERENCES encrypted_secrets(id) ON DELETE CASCADE,
    webhook_secret_id UUID REFERENCES encrypted_secrets(id) ON DELETE SET NULL,
    extra_ca_pem TEXT,
    oidc_issuer_url TEXT NOT NULL CHECK (char_length(btrim(oidc_issuer_url)) > 0),
    oidc_audience TEXT NOT NULL CHECK (char_length(btrim(oidc_audience)) > 0),
    pinned_jwks_json JSONB,
    auto_provision_enabled BOOLEAN NOT NULL DEFAULT FALSE,
    allowed_namespace_ids_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    mr_note_enabled_default BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_gitlab_connections_org_id
    ON gitlab_connections (organization_id, created_at DESC);

CREATE INDEX idx_gitlab_connections_oidc_issuer
    ON gitlab_connections (oidc_issuer_url);

CREATE TABLE gitlab_project_links (
    project_id UUID PRIMARY KEY REFERENCES projects(id) ON DELETE CASCADE,
    connection_id UUID NOT NULL REFERENCES gitlab_connections(id) ON DELETE CASCADE,
    gitlab_project_id BIGINT NOT NULL UNIQUE,
    path_with_namespace TEXT NOT NULL CHECK (char_length(btrim(path_with_namespace)) > 0),
    mr_note_enabled BOOLEAN,
    require_protected_ref BOOLEAN NOT NULL DEFAULT FALSE,
    allowed_source_project_ids_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_gitlab_project_links_connection_id
    ON gitlab_project_links (connection_id);

CREATE TABLE gitlab_mr_notes (
    project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    mr_iid INTEGER NOT NULL CHECK (mr_iid > 0),
    note_id BIGINT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (project_id, mr_iid)
);

CREATE TABLE IF NOT EXISTS oidc_jti_replay (
    jti TEXT PRIMARY KEY,
    issuer TEXT NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_oidc_jti_replay_expires_at
    ON oidc_jti_replay (expires_at);
