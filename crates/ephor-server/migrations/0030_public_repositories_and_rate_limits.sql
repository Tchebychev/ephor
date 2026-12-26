-- Organization opt-in for public GitHub.com and GitLab.com projects, plus
-- shared provider cooldowns and cached remote-reference inventories.

CREATE TABLE organization_public_scm_settings (
    organization_id UUID PRIMARY KEY REFERENCES organizations(id) ON DELETE CASCADE,
    enabled BOOLEAN NOT NULL DEFAULT FALSE,
    github_token_secret_id UUID REFERENCES encrypted_secrets(id) ON DELETE SET NULL,
    gitlab_token_secret_id UUID REFERENCES encrypted_secrets(id) ON DELETE SET NULL,
    inventory_cache_ttl_secs INTEGER NOT NULL DEFAULT 600
        CHECK (inventory_cache_ttl_secs BETWEEN 60 AND 86400),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE public_project_links (
    project_id UUID PRIMARY KEY REFERENCES projects(id) ON DELETE CASCADE,
    provider TEXT NOT NULL CHECK (provider IN ('github', 'gitlab')),
    host TEXT NOT NULL CHECK (
        (provider = 'github' AND host = 'github.com')
        OR (provider = 'gitlab' AND host = 'gitlab.com')
    ),
    repo_full_name TEXT NOT NULL CHECK (char_length(btrim(repo_full_name)) > 0),
    clone_url TEXT NOT NULL CHECK (char_length(btrim(clone_url)) > 0),
    web_url TEXT NOT NULL CHECK (char_length(btrim(web_url)) > 0),
    external_repo_id TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_public_project_links_host_repo
    ON public_project_links (host, repo_full_name);

CREATE TABLE outbound_host_rate_limits (
    host TEXT NOT NULL CHECK (host IN ('github.com', 'gitlab.com')),
    auth_scope TEXT NOT NULL CHECK (auth_scope IN ('anonymous', 'authenticated')),
    channel TEXT NOT NULL CHECK (channel IN ('api', 'git')),
    cooldown_until TIMESTAMPTZ,
    rate_limit_remaining BIGINT CHECK (rate_limit_remaining IS NULL OR rate_limit_remaining >= 0),
    rate_limit_limit BIGINT CHECK (rate_limit_limit IS NULL OR rate_limit_limit >= 0),
    rate_limit_reset_at TIMESTAMPTZ,
    consecutive_hits INTEGER NOT NULL DEFAULT 0 CHECK (consecutive_hits >= 0),
    last_status SMALLINT CHECK (last_status IS NULL OR last_status BETWEEN 100 AND 599),
    last_error_code TEXT,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (host, auth_scope, channel)
);

CREATE INDEX idx_outbound_host_rate_limits_cooldown
    ON outbound_host_rate_limits (cooldown_until)
    WHERE cooldown_until IS NOT NULL;

CREATE TABLE remote_reference_inventory_cache (
    project_id UUID PRIMARY KEY REFERENCES projects(id) ON DELETE CASCADE,
    items_json JSONB NOT NULL CHECK (jsonb_typeof(items_json) = 'array'),
    etag TEXT,
    last_modified TEXT,
    source_mode TEXT NOT NULL
        CHECK (source_mode IN ('git_smart_http', 'github_api', 'gitlab_api')),
    fetched_at TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    last_error_code TEXT,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CHECK (expires_at >= fetched_at)
);

CREATE INDEX idx_remote_reference_inventory_cache_expiry
    ON remote_reference_inventory_cache (expires_at);
