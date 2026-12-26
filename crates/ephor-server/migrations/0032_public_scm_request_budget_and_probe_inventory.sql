-- Cross-replica request pacing and reusable positive/negative pre-import probes.

ALTER TABLE outbound_host_rate_limits
    ADD COLUMN next_request_at TIMESTAMPTZ;

ALTER TABLE public_repository_probe_cache
    ADD COLUMN references_json JSONB NOT NULL DEFAULT '[]'::jsonb
        CHECK (jsonb_typeof(references_json) = 'array'),
    ADD COLUMN source_mode TEXT NOT NULL DEFAULT 'git_smart_http_v2'
        CHECK (source_mode IN ('git_smart_http_v2', 'git_smart_http_v0')),
    ADD COLUMN stale_until TIMESTAMPTZ;

UPDATE public_repository_probe_cache
SET stale_until = expires_at + INTERVAL '24 hours';

ALTER TABLE public_repository_probe_cache
    ALTER COLUMN stale_until SET NOT NULL;

CREATE INDEX idx_public_repository_probe_cache_stale_until
    ON public_repository_probe_cache (stale_until);
