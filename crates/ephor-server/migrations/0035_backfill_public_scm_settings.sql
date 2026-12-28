-- Backfill rows so the preceding opt-in application keeps existing organizations enabled on rollback.
INSERT INTO organization_public_scm_settings (organization_id, enabled)
SELECT id, TRUE
FROM organizations
ON CONFLICT (organization_id) DO UPDATE
SET enabled = TRUE,
    updated_at = now();
