-- Immutable SCM identity, negative probe caching, provider-user quota scopes,
-- and expiring distributed leases for public SCM requests.

ALTER TABLE organization_public_scm_settings
    ADD COLUMN github_token_owner_id BIGINT
        CHECK (github_token_owner_id IS NULL OR github_token_owner_id > 0),
    ADD COLUMN gitlab_token_owner_id BIGINT
        CHECK (gitlab_token_owner_id IS NULL OR gitlab_token_owner_id > 0),
    ADD COLUMN max_active_scan_jobs SMALLINT NOT NULL DEFAULT 1
        CHECK (max_active_scan_jobs BETWEEN 1 AND 4);

ALTER TABLE public_project_links
    ALTER COLUMN external_repo_id SET NOT NULL,
    ADD COLUMN identity_status TEXT NOT NULL DEFAULT 'active'
        CHECK (identity_status IN ('active', 'needs_confirmation', 'not_public')),
    ADD COLUMN last_identity_verified_at TIMESTAMPTZ,
    ADD CONSTRAINT public_project_links_external_repo_id_nonempty
        CHECK (char_length(btrim(external_repo_id)) > 0);

ALTER TABLE outbound_host_rate_limits
    DROP CONSTRAINT outbound_host_rate_limits_auth_scope_check,
    ADD CONSTRAINT outbound_host_rate_limits_auth_scope_check
        CHECK (auth_scope = 'anonymous' OR auth_scope ~ '^user:[1-9][0-9]*$');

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
    checked_at TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    last_http_status SMALLINT CHECK (last_http_status IS NULL OR last_http_status BETWEEN 100 AND 599),
    last_error_code TEXT,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (host, normalized_repo_path),
    CHECK (expires_at >= checked_at),
    CHECK (status != 'public' OR external_repo_id IS NOT NULL)
);

CREATE INDEX idx_public_repository_probe_cache_expiry
    ON public_repository_probe_cache (expires_at);

ALTER TABLE remote_reference_inventory_cache
    ADD COLUMN cache_status TEXT NOT NULL DEFAULT 'fresh'
        CHECK (cache_status IN ('fresh', 'not_found', 'not_public', 'permission_error', 'unknown')),
    ADD COLUMN stale_until TIMESTAMPTZ,
    ADD COLUMN last_http_status SMALLINT
        CHECK (last_http_status IS NULL OR last_http_status BETWEEN 100 AND 599);

UPDATE remote_reference_inventory_cache
SET stale_until = expires_at + INTERVAL '24 hours';

ALTER TABLE remote_reference_inventory_cache
    ALTER COLUMN stale_until SET NOT NULL;

CREATE INDEX idx_remote_reference_inventory_cache_stale_until
    ON remote_reference_inventory_cache (stale_until);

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

ALTER TABLE scan_jobs
    ADD COLUMN rate_limit_deferrals INTEGER NOT NULL DEFAULT 0
        CHECK (rate_limit_deferrals >= 0),
    ADD COLUMN last_rate_limited_at TIMESTAMPTZ;
