-- Persist periodic health results for configured upstream connections.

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
