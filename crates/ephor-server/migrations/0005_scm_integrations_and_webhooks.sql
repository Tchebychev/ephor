-- Private GitHub / GHES and GitLab integrations, Standard Webhooks v1.0.0 outbound
-- deliveries, and periodic upstream integration health checks.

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
    server_scan_enabled BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (organization_id, api_base_url, installation_id)
);

CREATE INDEX idx_github_installations_oidc_issuer
    ON github_installations (oidc_issuer_url);

CREATE TABLE github_project_links (
    project_id UUID PRIMARY KEY REFERENCES projects(id) ON DELETE CASCADE,
    installation_id UUID NOT NULL REFERENCES github_installations(id) ON DELETE CASCADE,
    repository_id BIGINT NOT NULL CHECK (repository_id > 0),
    repository_owner_id BIGINT CHECK (repository_owner_id IS NULL OR repository_owner_id > 0),
    repo_full_name TEXT NOT NULL CHECK (char_length(btrim(repo_full_name)) > 0),
    pr_comment_enabled BOOLEAN,
    allowed_refs_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    allowed_workflow_refs_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_github_project_links_installation_repo
    ON github_project_links (installation_id, repository_id);

CREATE TABLE github_pr_comments (
    project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    pr_number INTEGER NOT NULL CHECK (pr_number > 0),
    comment_id BIGINT NOT NULL CHECK (comment_id > 0),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (project_id, pr_number)
);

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
    server_scan_enabled BOOLEAN NOT NULL DEFAULT FALSE,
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
    gitlab_project_id BIGINT NOT NULL,
    path_with_namespace TEXT NOT NULL CHECK (char_length(btrim(path_with_namespace)) > 0),
    mr_note_enabled BOOLEAN,
    require_protected_ref BOOLEAN NOT NULL DEFAULT FALSE,
    allowed_source_project_ids_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_gitlab_project_links_connection_project
    ON gitlab_project_links (connection_id, gitlab_project_id);

CREATE TABLE gitlab_mr_notes (
    project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    mr_iid INTEGER NOT NULL CHECK (mr_iid > 0),
    note_id BIGINT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (project_id, mr_iid)
);

CREATE TABLE outbound_webhooks (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    project_id UUID REFERENCES projects(id) ON DELETE CASCADE,
    name TEXT NOT NULL CHECK (char_length(btrim(name)) > 0),
    target_url TEXT NOT NULL CHECK (char_length(btrim(target_url)) > 0),
    signing_secret_id UUID NOT NULL REFERENCES encrypted_secrets(id) ON DELETE CASCADE,
    subscribed_events TEXT[] NOT NULL CHECK (
        cardinality(subscribed_events) > 0
        AND subscribed_events <@ ARRAY[
            'scan.completed',
            'quality_gate.failed',
            'alert.opened',
            'alert.triaged',
            'suppression.added'
        ]::TEXT[]
    ),
    min_severity TEXT CHECK (
        min_severity IS NULL
        OR min_severity IN ('info', 'low', 'medium', 'high', 'critical')
    ),
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_outbound_webhooks_org_enabled
    ON outbound_webhooks (organization_id, enabled, project_id);

CREATE INDEX idx_outbound_webhooks_project
    ON outbound_webhooks (project_id)
    WHERE project_id IS NOT NULL;

CREATE TABLE webhook_deliveries (
    id TEXT PRIMARY KEY CHECK (id LIKE 'msg_%' AND char_length(id) >= 8),
    webhook_id UUID NOT NULL REFERENCES outbound_webhooks(id) ON DELETE CASCADE,
    event_type TEXT NOT NULL CHECK (
        event_type IN (
            'scan.completed',
            'quality_gate.failed',
            'alert.opened',
            'alert.triaged',
            'suppression.added',
            'webhook.test'
        )
    ),
    payload_json JSONB NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending'
        CHECK (status IN ('pending', 'delivered', 'dead_letter')),
    attempt_count INTEGER NOT NULL DEFAULT 0 CHECK (attempt_count >= 0),
    max_attempts INTEGER NOT NULL DEFAULT 5 CHECK (max_attempts > 0),
    last_http_status INTEGER,
    last_error TEXT,
    last_attempt_at TIMESTAMPTZ,
    next_retry_at TIMESTAMPTZ,
    delivered_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_webhook_deliveries_webhook_created
    ON webhook_deliveries (webhook_id, created_at DESC, id DESC);

CREATE INDEX idx_webhook_deliveries_webhook_status_created
    ON webhook_deliveries (webhook_id, status, created_at DESC, id DESC);

CREATE INDEX idx_webhook_deliveries_last_attempt
    ON webhook_deliveries (webhook_id, last_attempt_at DESC)
    WHERE last_attempt_at IS NOT NULL;

CREATE INDEX idx_webhook_deliveries_last_success
    ON webhook_deliveries (webhook_id, delivered_at DESC)
    WHERE delivered_at IS NOT NULL;

CREATE TABLE integration_health_checks (
    provider TEXT NOT NULL
        CHECK (provider IN ('github', 'gitlab', 'oidc', 'ldap')),
    integration_id UUID NOT NULL,
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    status TEXT NOT NULL DEFAULT 'unknown'
        CHECK (status IN ('unknown', 'healthy', 'degraded', 'failing')),
    consecutive_failures INTEGER NOT NULL DEFAULT 0 CHECK (consecutive_failures >= 0),
    last_checked_at TIMESTAMPTZ,
    last_success_at TIMESTAMPTZ,
    next_check_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    lease_until TIMESTAMPTZ,
    source_updated_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (provider, integration_id)
);

CREATE INDEX idx_integration_health_checks_due
    ON integration_health_checks (next_check_at, lease_until);

CREATE INDEX idx_integration_health_checks_org_provider
    ON integration_health_checks (organization_id, provider, integration_id);
