-- GitHub & GHES integration: GitHub App installations, immutable project links,
-- idempotent PR comments, and shared CI OIDC jti anti-replay table (#61).

CREATE TABLE github_installations (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    name TEXT NOT NULL DEFAULT 'GitHub App',
    app_id BIGINT NOT NULL CHECK (app_id > 0),
    client_id TEXT,
    installation_id BIGINT NOT NULL CHECK (installation_id > 0),
    api_base_url TEXT NOT NULL DEFAULT 'https://api.github.com',
    private_key_secret_id UUID NOT NULL REFERENCES encrypted_secrets(id) ON DELETE RESTRICT,
    webhook_secret_id UUID REFERENCES encrypted_secrets(id) ON DELETE SET NULL,
    custom_ca_pem TEXT,
    oidc_issuer_url TEXT NOT NULL DEFAULT 'https://token.actions.githubusercontent.com',
    oidc_audience TEXT NOT NULL CHECK (char_length(btrim(oidc_audience)) > 0),
    pinned_jwks_json JSONB,
    oidc_allowed_owner_id BIGINT CHECK (oidc_allowed_owner_id IS NULL OR oidc_allowed_owner_id > 0),
    auto_provision_enabled BOOLEAN NOT NULL DEFAULT FALSE,
    pr_comment_enabled_default BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (organization_id, api_base_url, installation_id)
);

CREATE INDEX idx_github_installations_org
    ON github_installations (organization_id);

CREATE INDEX idx_github_installations_oidc_issuer
    ON github_installations (oidc_issuer_url);

CREATE TABLE github_project_links (
    project_id UUID PRIMARY KEY REFERENCES projects(id) ON DELETE CASCADE,
    installation_id UUID NOT NULL REFERENCES github_installations(id) ON DELETE CASCADE,
    repository_id BIGINT NOT NULL UNIQUE CHECK (repository_id > 0),
    repository_owner_id BIGINT CHECK (repository_owner_id IS NULL OR repository_owner_id > 0),
    repo_full_name TEXT NOT NULL CHECK (char_length(btrim(repo_full_name)) > 0),
    pr_comment_enabled BOOLEAN,
    allowed_refs_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    allowed_workflow_refs_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_github_project_links_installation
    ON github_project_links (installation_id);

CREATE TABLE github_pr_comments (
    project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    pr_number INTEGER NOT NULL CHECK (pr_number > 0),
    comment_id BIGINT NOT NULL CHECK (comment_id > 0),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (project_id, pr_number)
);

CREATE TABLE IF NOT EXISTS oidc_jti_replay (
    jti TEXT PRIMARY KEY,
    issuer TEXT NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_oidc_jti_replay_expires_at
    ON oidc_jti_replay (expires_at);
