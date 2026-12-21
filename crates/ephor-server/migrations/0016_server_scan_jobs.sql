-- Server-side opt-in ScanJob orchestration and scanner queue segregation (ADR 0008).

ALTER TABLE jobs
    ADD COLUMN queue TEXT NOT NULL DEFAULT 'core'
        CHECK (queue IN ('core', 'scanner'));

CREATE INDEX idx_jobs_queue_status_run_at
    ON jobs (queue, status, run_at);

CREATE TABLE scan_jobs (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    schedule_id UUID NULL,
    trigger_kind TEXT NOT NULL CHECK (trigger_kind IN ('manual', 'schedule', 'import')),
    ref_kind TEXT NOT NULL CHECK (ref_kind IN ('branch', 'tag')),
    ref_short_name TEXT NOT NULL CHECK (length(trim(ref_short_name)) > 0),
    requested_pillars TEXT[] NOT NULL CHECK (cardinality(requested_pillars) >= 1),
    status TEXT NOT NULL DEFAULT 'queued'
        CHECK (status IN ('queued', 'running', 'succeeded', 'failed', 'cancelled')),
    requested_by UUID NULL REFERENCES users(id) ON DELETE SET NULL,
    resolved_commit_sha TEXT NULL,
    scan_run_id UUID NULL REFERENCES scan_runs(id) ON DELETE SET NULL,
    cancel_requested_at TIMESTAMPTZ NULL,
    error_message TEXT NULL,
    started_at TIMESTAMPTZ NULL,
    finished_at TIMESTAMPTZ NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Enforce atomic deduplication: at most one active (queued or running) ScanJob per
-- (Project, TrackedReference).
CREATE UNIQUE INDEX idx_scan_jobs_active_unique
    ON scan_jobs (project_id, ref_kind, ref_short_name)
    WHERE status IN ('queued', 'running');

CREATE INDEX idx_scan_jobs_project_created
    ON scan_jobs (project_id, created_at DESC);

CREATE INDEX idx_scan_jobs_org_status
    ON scan_jobs (organization_id, status, created_at DESC);

ALTER TABLE scan_runs
    ADD COLUMN scan_job_id UUID NULL REFERENCES scan_jobs(id) ON DELETE SET NULL,
    ADD COLUMN source TEXT NOT NULL DEFAULT 'push'
        CHECK (source IN ('push', 'server_scanner'));

CREATE INDEX idx_scan_runs_scan_job_id
    ON scan_runs (scan_job_id)
    WHERE scan_job_id IS NOT NULL;
