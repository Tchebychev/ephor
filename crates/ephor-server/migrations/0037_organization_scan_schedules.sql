CREATE TABLE organization_scan_schedules (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    all_projects BOOLEAN NOT NULL DEFAULT FALSE,
    ref_kind TEXT NOT NULL DEFAULT 'branch' CHECK (ref_kind IN ('branch', 'tag')),
    ref_short_name TEXT NULL CHECK (ref_short_name IS NULL OR length(trim(ref_short_name)) > 0),
    cron_expr TEXT NOT NULL CHECK (length(trim(cron_expr)) > 0),
    timezone TEXT NOT NULL DEFAULT 'UTC' CHECK (length(trim(timezone)) > 0),
    pillars TEXT[] NOT NULL CHECK (cardinality(pillars) >= 1),
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    created_by UUID NULL REFERENCES users(id) ON DELETE SET NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

ALTER TABLE scan_schedules
    ADD COLUMN organization_schedule_id UUID
        REFERENCES organization_scan_schedules(id) ON DELETE CASCADE;

CREATE UNIQUE INDEX idx_scan_schedules_organization_group_project
    ON scan_schedules (organization_schedule_id, project_id)
    WHERE organization_schedule_id IS NOT NULL;
