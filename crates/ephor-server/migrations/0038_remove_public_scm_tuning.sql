ALTER TABLE organization_public_scm_settings
    DROP COLUMN inventory_cache_ttl_secs,
    DROP COLUMN max_active_scan_jobs;

UPDATE public_repository_probe_cache
SET expires_at = checked_at + INTERVAL '600 seconds',
    stale_until = checked_at + INTERVAL '24 hours 10 minutes'
WHERE status = 'public';

UPDATE remote_reference_inventory_cache AS cache
SET expires_at = cache.fetched_at + INTERVAL '600 seconds',
    stale_until = cache.fetched_at + INTERVAL '24 hours 10 minutes'
FROM public_project_links AS public_link
WHERE cache.project_id = public_link.project_id;
