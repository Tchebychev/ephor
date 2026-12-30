UPDATE remote_reference_inventory_cache AS cache
SET expires_at = cache.fetched_at + INTERVAL '600 seconds',
    stale_until = cache.fetched_at + INTERVAL '24 hours 10 minutes'
FROM public_project_links AS public_link
WHERE cache.project_id = public_link.project_id;
