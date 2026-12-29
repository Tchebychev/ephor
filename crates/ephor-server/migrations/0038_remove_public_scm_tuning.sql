ALTER TABLE organization_public_scm_settings
    DROP COLUMN inventory_cache_ttl_secs,
    DROP COLUMN max_active_scan_jobs;

UPDATE public_repository_probe_cache
SET expires_at = checked_at + INTERVAL '600 seconds',
    stale_until = checked_at + INTERVAL '24 hours 10 minutes'
WHERE status = 'public';
