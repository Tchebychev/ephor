-- Collaborative triage, alert search/filtering indexes, and AcceptedRisk expiration support (#55).

ALTER TABLE alert_events DROP CONSTRAINT IF EXISTS alert_events_event_type_check;
ALTER TABLE alert_events
    ADD CONSTRAINT alert_events_event_type_check CHECK (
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
    );

CREATE INDEX IF NOT EXISTS idx_alerts_project_severity_pillar_presence
    ON alerts (project_id, severity, pillar, presence);

CREATE INDEX IF NOT EXISTS idx_alerts_project_last_seen
    ON alerts (project_id, last_seen_at DESC, id DESC);

CREATE INDEX IF NOT EXISTS idx_scan_runs_project_pr_created
    ON scan_runs (project_id, pr_number, created_at DESC, id DESC)
    WHERE pr_number IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_triage_decisions_active_accepted_risk_expiry
    ON triage_decisions (expires_at)
    WHERE is_active = TRUE AND decision = 'accepted_risk' AND expires_at IS NOT NULL;
