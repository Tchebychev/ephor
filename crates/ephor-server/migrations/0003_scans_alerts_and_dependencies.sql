-- Scan ingestion, persistent Alert lifecycle, append-only AlertEvent timeline,
-- project-scoped collaborative TriageDecisions, and latest dependency graphs.

CREATE TABLE scan_runs (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    tracked_branch_id UUID REFERENCES tracked_branches(id) ON DELETE SET NULL,
    ref_name TEXT NOT NULL,
    commit_sha TEXT NOT NULL,
    pr_number INTEGER CHECK (pr_number IS NULL OR pr_number > 0),
    pr_base_branch TEXT,
    mode TEXT NOT NULL CHECK (mode IN ('full', 'diff', 'staged')),
    format TEXT NOT NULL CHECK (format IN ('ephor_json', 'sarif')),
    idempotency_key TEXT NOT NULL,
    ci_run_id TEXT,
    status TEXT NOT NULL DEFAULT 'queued'
        CHECK (status IN ('queued', 'processing', 'completed', 'failed')),
    quality_gate_status TEXT NOT NULL DEFAULT 'pending'
        CHECK (quality_gate_status IN ('pending', 'pass', 'fail')),
    outcomes_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    summary_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    error_message TEXT,
    raw_payload BYTEA,
    raw_payload_expires_at TIMESTAMPTZ,
    -- Foreign key to scan_jobs(id) is added in 0006_server_scanning.sql once scan_jobs exists.
    scan_job_id UUID,
    source TEXT NOT NULL DEFAULT 'push'
        CHECK (source IN ('push', 'server_scanner')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    completed_at TIMESTAMPTZ,
    UNIQUE (project_id, idempotency_key)
);

CREATE INDEX idx_scan_runs_project_created
    ON scan_runs (project_id, created_at DESC, id DESC);

CREATE INDEX idx_scan_runs_status
    ON scan_runs (status)
    WHERE status IN ('queued', 'processing');

CREATE INDEX idx_scan_runs_raw_payload_expiry
    ON scan_runs (raw_payload_expires_at)
    WHERE raw_payload IS NOT NULL AND raw_payload_expires_at IS NOT NULL;

CREATE INDEX idx_scan_runs_project_pr_created
    ON scan_runs (project_id, pr_number, created_at DESC, id DESC)
    WHERE pr_number IS NOT NULL;

CREATE INDEX idx_scan_runs_failed_payload_purge
    ON scan_runs (project_id, updated_at)
    WHERE raw_payload IS NOT NULL AND status = 'failed';

CREATE INDEX idx_scan_runs_ephemeral_retention
    ON scan_runs (project_id, created_at)
    WHERE (pr_number IS NOT NULL OR tracked_branch_id IS NULL)
      AND status IN ('completed', 'failed');

CREATE INDEX idx_scan_runs_completed_reference
    ON scan_runs (project_id, tracked_branch_id, created_at DESC, id DESC)
    WHERE status = 'completed' AND pr_number IS NULL AND tracked_branch_id IS NOT NULL;

CREATE INDEX idx_scan_runs_scan_job_id
    ON scan_runs (scan_job_id)
    WHERE scan_job_id IS NOT NULL;

CREATE TABLE alerts (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    tracked_branch_id UUID REFERENCES tracked_branches(id) ON DELETE CASCADE,
    pr_number INTEGER CHECK (pr_number IS NULL OR pr_number > 0),
    fingerprint TEXT NOT NULL,
    pillar TEXT NOT NULL CHECK (pillar IN ('sast', 'sca', 'secrets')),
    rule_id TEXT NOT NULL,
    title TEXT NOT NULL,
    message TEXT NOT NULL,
    severity TEXT NOT NULL CHECK (severity IN ('info', 'low', 'medium', 'high', 'critical')),
    file_path TEXT NOT NULL,
    start_line INTEGER NOT NULL CHECK (start_line >= 0),
    end_line INTEGER,
    start_column INTEGER,
    end_column INTEGER,
    engine TEXT NOT NULL,
    snippet TEXT,
    remediation_summary TEXT,
    fixed_version TEXT,
    reference_url TEXT,
    metadata_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    presence TEXT NOT NULL DEFAULT 'open'
        CHECK (presence IN ('open', 'suppressed_in_code', 'fixed')),
    suppression_source TEXT
        CHECK (
            suppression_source IS NULL
            OR suppression_source IN ('inline', 'legacy_inline', 'baseline')
        ),
    suppression_reason TEXT,
    first_seen_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    first_seen_commit TEXT NOT NULL,
    last_seen_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen_commit TEXT NOT NULL,
    reopened_count INTEGER NOT NULL DEFAULT 0 CHECK (reopened_count >= 0),
    fixed_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CHECK (
        (tracked_branch_id IS NOT NULL AND pr_number IS NULL)
        OR (tracked_branch_id IS NULL AND pr_number IS NOT NULL)
    )
);

CREATE UNIQUE INDEX uq_alerts_tracked_branch_fingerprint
    ON alerts (project_id, tracked_branch_id, fingerprint)
    WHERE tracked_branch_id IS NOT NULL AND pr_number IS NULL;

CREATE UNIQUE INDEX uq_alerts_pr_fingerprint
    ON alerts (project_id, pr_number, fingerprint)
    WHERE pr_number IS NOT NULL AND tracked_branch_id IS NULL;

CREATE INDEX idx_alerts_project_branch_pillar_presence
    ON alerts (project_id, tracked_branch_id, pillar, presence)
    WHERE tracked_branch_id IS NOT NULL;

CREATE INDEX idx_alerts_project_pr_presence
    ON alerts (project_id, pr_number, presence)
    WHERE pr_number IS NOT NULL;

CREATE INDEX idx_alerts_project_fingerprint
    ON alerts (project_id, fingerprint);

CREATE INDEX idx_alerts_project_severity_pillar_presence
    ON alerts (project_id, severity, pillar, presence);

CREATE INDEX idx_alerts_project_last_seen
    ON alerts (project_id, last_seen_at DESC, id DESC);

CREATE INDEX idx_alerts_fixed_retention
    ON alerts (project_id, fixed_at)
    WHERE presence = 'fixed' AND fixed_at IS NOT NULL;

CREATE TABLE alert_events (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    alert_id UUID NOT NULL REFERENCES alerts(id) ON DELETE CASCADE,
    scan_run_id UUID REFERENCES scan_runs(id) ON DELETE SET NULL,
    actor_user_id UUID REFERENCES users(id) ON DELETE SET NULL,
    actor_label TEXT NOT NULL,
    event_type TEXT NOT NULL CHECK (
        event_type IN (
            'opened',
            'severity_changed',
            'fixed',
            'reopened',
            'suppressed_in_code',
            'triaged',
            'triage_expired',
            'commented'
        )
    ),
    details_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_alert_events_alert_created
    ON alert_events (alert_id, created_at ASC, id ASC);

CREATE FUNCTION prevent_alert_event_mutation() RETURNS TRIGGER AS $$
BEGIN
    IF TG_OP = 'UPDATE' THEN
        -- Permit ONLY foreign-key ON DELETE SET NULL on scan_run_id / actor_user_id
        -- once the referenced parent row has been deleted; block every other UPDATE.
        IF NEW.id = OLD.id
           AND NEW.alert_id = OLD.alert_id
           AND NEW.actor_label = OLD.actor_label
           AND NEW.event_type = OLD.event_type
           AND NEW.details_json = OLD.details_json
           AND NEW.created_at = OLD.created_at
           AND (
               NEW.scan_run_id IS NOT DISTINCT FROM OLD.scan_run_id
               OR (NEW.scan_run_id IS NULL AND NOT EXISTS (SELECT 1 FROM scan_runs WHERE id = OLD.scan_run_id))
           )
           AND (
               NEW.actor_user_id IS NOT DISTINCT FROM OLD.actor_user_id
               OR (NEW.actor_user_id IS NULL AND NOT EXISTS (SELECT 1 FROM users WHERE id = OLD.actor_user_id))
           )
        THEN
            RETURN NEW;
        END IF;
        RAISE EXCEPTION 'alert_events is append-only; UPDATE is not permitted';
    END IF;
    IF EXISTS (SELECT 1 FROM alerts WHERE id = OLD.alert_id) THEN
        RAISE EXCEPTION 'alert_events is append-only; DELETE is not permitted';
    END IF;
    RETURN OLD;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER trg_alert_events_append_only
    BEFORE UPDATE OR DELETE ON alert_events
    FOR EACH ROW
    EXECUTE FUNCTION prevent_alert_event_mutation();

CREATE TABLE triage_decisions (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    fingerprint TEXT NOT NULL,
    decision TEXT NOT NULL CHECK (
        decision IN ('false_positive', 'accepted_risk', 'mitigated')
    ),
    reason TEXT NOT NULL CHECK (char_length(btrim(reason)) > 0),
    expires_at TIMESTAMPTZ,
    actor_user_id UUID REFERENCES users(id) ON DELETE SET NULL,
    actor_label TEXT NOT NULL,
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE UNIQUE INDEX uq_triage_decisions_active_project_fingerprint
    ON triage_decisions (project_id, fingerprint)
    WHERE is_active = TRUE;

CREATE INDEX idx_triage_decisions_project_fingerprint
    ON triage_decisions (project_id, fingerprint, created_at DESC);

CREATE INDEX idx_triage_decisions_active_accepted_risk_expiry
    ON triage_decisions (expires_at)
    WHERE is_active = TRUE AND decision = 'accepted_risk' AND expires_at IS NOT NULL;

CREATE TABLE dependency_snapshots (
    tracked_branch_id UUID PRIMARY KEY REFERENCES tracked_branches(id) ON DELETE CASCADE,
    project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    scan_run_id UUID REFERENCES scan_runs(id) ON DELETE SET NULL,
    commit_sha TEXT NOT NULL,
    graphs JSONB NOT NULL,
    package_count INTEGER NOT NULL CHECK (package_count >= 0),
    collected_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX idx_dependency_snapshots_project
    ON dependency_snapshots (project_id);
