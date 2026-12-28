ALTER TABLE organization_public_scm_settings
    DROP CONSTRAINT organization_public_scm_settings_max_active_scan_jobs_check;

ALTER TABLE organization_public_scm_settings
    ALTER COLUMN max_active_scan_jobs SET DEFAULT 0,
    ADD CONSTRAINT organization_public_scm_settings_max_active_scan_jobs_check
        CHECK (max_active_scan_jobs BETWEEN 0 AND 4);

UPDATE organization_public_scm_settings
SET max_active_scan_jobs = 0
WHERE max_active_scan_jobs <> 0;
