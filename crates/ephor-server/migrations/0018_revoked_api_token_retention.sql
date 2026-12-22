-- Configurable retention for revoked API token records.

ALTER TABLE organizations
    ADD COLUMN revoked_api_token_retention_days INTEGER NOT NULL DEFAULT 90
        CHECK (revoked_api_token_retention_days >= 1 AND revoked_api_token_retention_days <= 3650);

CREATE INDEX idx_api_tokens_revoked_retention
    ON api_tokens (organization_id, revoked_at)
    WHERE revoked_at IS NOT NULL;
