-- Periodic cron ScanSchedules (5-field POSIX + IANA timezone; ADR 0008 / #71).

CREATE TABLE scan_schedules (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    ref_kind TEXT NOT NULL DEFAULT 'branch' CHECK (ref_kind IN ('branch', 'tag')),
    ref_short_name TEXT NULL CHECK (ref_short_name IS NULL OR length(trim(ref_short_name)) > 0),
    cron_expr TEXT NOT NULL CHECK (length(trim(cron_expr)) > 0),
    timezone TEXT NOT NULL DEFAULT 'UTC' CHECK (length(trim(timezone)) > 0),
    pillars TEXT[] NOT NULL CHECK (cardinality(pillars) >= 1),
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    next_run_at TIMESTAMPTZ NOT NULL,
    last_run_at TIMESTAMPTZ NULL,
    last_job_id UUID NULL REFERENCES scan_jobs(id) ON DELETE SET NULL,
    created_by UUID NULL REFERENCES users(id) ON DELETE SET NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_scan_schedules_due
    ON scan_schedules (next_run_at)
    WHERE enabled = TRUE;

CREATE INDEX idx_scan_schedules_project
    ON scan_schedules (project_id, created_at DESC);

ALTER TABLE scan_jobs
    ADD CONSTRAINT fk_scan_jobs_schedule
        FOREIGN KEY (schedule_id) REFERENCES scan_schedules(id) ON DELETE SET NULL;
