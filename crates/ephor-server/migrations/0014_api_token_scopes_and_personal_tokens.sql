-- Scoped API token permissions (`scans:write`, `scans:read`, `alerts:read`) and personal (`user`) tokens.
-- Existing tokens keep their legacy ingestion capabilities (`scans:write`, `scans:read`) without gaining `alerts:read`.

ALTER TABLE api_tokens
    ADD COLUMN owner_user_id UUID REFERENCES users(id) ON DELETE CASCADE,
    ADD COLUMN permissions TEXT[] NOT NULL DEFAULT ARRAY['scans:write', 'scans:read']::TEXT[];

ALTER TABLE api_tokens
    ADD CONSTRAINT api_tokens_scope_exclusivity_check
        CHECK (NOT (project_id IS NOT NULL AND owner_user_id IS NOT NULL)),
    ADD CONSTRAINT api_tokens_permissions_check
        CHECK (
            cardinality(permissions) > 0
            AND array_position(permissions, NULL) IS NULL
            AND permissions <@ ARRAY['scans:write', 'scans:read', 'alerts:read']::TEXT[]
        );

CREATE INDEX idx_api_tokens_owner_user_id
    ON api_tokens (organization_id, owner_user_id)
    WHERE owner_user_id IS NOT NULL;
