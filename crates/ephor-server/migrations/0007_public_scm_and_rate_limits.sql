-- Public GitHub.com / GitLab.com repository configuration, immutable repository links,
-- shared outbound provider rate limits and distributed request leases, and probe/reference caches.

CREATE TABLE organization_public_scm_settings (
    organization_id UUID PRIMARY KEY REFERENCES organizations(id) ON DELETE CASCADE,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    github_token_secret_id UUID REFERENCES encrypted_secrets(id) ON DELETE SET NULL,
    github_token_owner_id BIGINT
        CHECK (github_token_owner_id IS NULL OR github_token_owner_id > 0),
    gitlab_token_secret_id UUID REFERENCES encrypted_secrets(id) ON DELETE SET NULL,
    gitlab_token_owner_id BIGINT
        CHECK (gitlab_token_owner_id IS NULL OR gitlab_token_owner_id > 0),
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
    external_repo_id TEXT NOT NULL,
    identity_status TEXT NOT NULL DEFAULT 'active'
        CHECK (identity_status IN ('active', 'needs_confirmation', 'not_public')),
    last_identity_verified_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT public_project_links_external_repo_id_nonempty
        CHECK (char_length(btrim(external_repo_id)) > 0)
);

CREATE INDEX idx_public_project_links_host_repo
    ON public_project_links (host, repo_full_name);

CREATE TABLE outbound_host_rate_limits (
    host TEXT NOT NULL CHECK (host IN ('github.com', 'gitlab.com')),
    auth_scope TEXT NOT NULL,
    channel TEXT NOT NULL CHECK (channel IN ('api', 'git')),
    cooldown_until TIMESTAMPTZ,
    rate_limit_remaining BIGINT CHECK (rate_limit_remaining IS NULL OR rate_limit_remaining >= 0),
    rate_limit_limit BIGINT CHECK (rate_limit_limit IS NULL OR rate_limit_limit >= 0),
    rate_limit_reset_at TIMESTAMPTZ,
    next_request_at TIMESTAMPTZ,
    consecutive_hits INTEGER NOT NULL DEFAULT 0 CHECK (consecutive_hits >= 0),
    last_status SMALLINT CHECK (last_status IS NULL OR last_status BETWEEN 100 AND 599),
    last_error_code TEXT,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (host, auth_scope, channel),
    CONSTRAINT outbound_host_rate_limits_auth_scope_check
        CHECK (auth_scope = 'anonymous' OR auth_scope ~ '^user:[1-9][0-9]*$')
);

CREATE INDEX idx_outbound_host_rate_limits_cooldown
    ON outbound_host_rate_limits (cooldown_until)
    WHERE cooldown_until IS NOT NULL;

CREATE TABLE outbound_host_rate_limit_leases (
    lease_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    host TEXT NOT NULL CHECK (host IN ('github.com', 'gitlab.com')),
    auth_scope TEXT NOT NULL
        CHECK (auth_scope = 'anonymous' OR auth_scope ~ '^user:[1-9][0-9]*$'),
    channel TEXT NOT NULL CHECK (channel IN ('api', 'git')),
    expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_outbound_host_rate_limit_leases_scope_expiry
    ON outbound_host_rate_limit_leases (host, auth_scope, channel, expires_at);

CREATE TABLE remote_reference_inventory_cache (
    project_id UUID PRIMARY KEY REFERENCES projects(id) ON DELETE CASCADE,
    items_json JSONB NOT NULL CHECK (jsonb_typeof(items_json) = 'array'),
    etag TEXT,
    last_modified TEXT,
    source_mode TEXT NOT NULL
        CHECK (source_mode IN ('git_smart_http', 'github_api', 'gitlab_api')),
    fetched_at TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    cache_status TEXT NOT NULL DEFAULT 'fresh'
        CHECK (cache_status IN ('fresh', 'not_found', 'not_public', 'permission_error', 'unknown')),
    stale_until TIMESTAMPTZ NOT NULL,
    last_http_status SMALLINT
        CHECK (last_http_status IS NULL OR last_http_status BETWEEN 100 AND 599),
    last_error_code TEXT,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CHECK (expires_at >= fetched_at)
);

CREATE INDEX idx_remote_reference_inventory_cache_expiry
    ON remote_reference_inventory_cache (expires_at);

CREATE INDEX idx_remote_reference_inventory_cache_stale_until
    ON remote_reference_inventory_cache (stale_until);

CREATE TABLE public_repository_probe_cache (
    host TEXT NOT NULL CHECK (host IN ('github.com', 'gitlab.com')),
    normalized_repo_path TEXT NOT NULL CHECK (char_length(btrim(normalized_repo_path)) > 0),
    provider TEXT NOT NULL CHECK (
        (provider = 'github' AND host = 'github.com')
        OR (provider = 'gitlab' AND host = 'gitlab.com')
    ),
    repo_full_name TEXT NOT NULL CHECK (char_length(btrim(repo_full_name)) > 0),
    status TEXT NOT NULL
        CHECK (status IN ('public', 'not_found', 'not_public', 'permission_error')),
    external_repo_id TEXT,
    default_branch TEXT,
    clone_url TEXT,
    web_url TEXT,
    etag TEXT,
    last_modified TEXT,
    references_json JSONB NOT NULL DEFAULT '[]'::jsonb
        CHECK (jsonb_typeof(references_json) = 'array'),
    source_mode TEXT NOT NULL DEFAULT 'git_smart_http_v2'
        CHECK (source_mode IN ('git_smart_http_v2', 'git_smart_http_v0')),
    checked_at TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    stale_until TIMESTAMPTZ NOT NULL,
    last_http_status SMALLINT
        CHECK (last_http_status IS NULL OR last_http_status BETWEEN 100 AND 599),
    last_error_code TEXT,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (host, normalized_repo_path),
    CHECK (expires_at >= checked_at),
    CHECK (status != 'public' OR external_repo_id IS NOT NULL)
);

CREATE INDEX idx_public_repository_probe_cache_expiry
    ON public_repository_probe_cache (expires_at);

CREATE INDEX idx_public_repository_probe_cache_stale_until
    ON public_repository_probe_cache (stale_until);
