-- Public repository access is no longer an Organization opt-in.
-- Keep the legacy column true so rollback to the preceding application version remains available.
UPDATE organization_public_scm_settings
SET enabled = TRUE
WHERE enabled = FALSE;

ALTER TABLE organization_public_scm_settings
    ALTER COLUMN enabled SET DEFAULT TRUE;
