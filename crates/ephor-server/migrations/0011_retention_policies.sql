-- Per-organization configurable retention policies and retention-aware append-only AuditLog trigger (#64).

ALTER TABLE organizations
    ADD COLUMN failed_payload_retention_days INTEGER NOT NULL DEFAULT 7
        CHECK (failed_payload_retention_days >= 1 AND failed_payload_retention_days <= 3650),
    ADD COLUMN ephemeral_scan_retention_days INTEGER NOT NULL DEFAULT 90
        CHECK (ephemeral_scan_retention_days >= 1 AND ephemeral_scan_retention_days <= 3650),
    ADD COLUMN fixed_alert_retention_days INTEGER NOT NULL DEFAULT 365
        CHECK (fixed_alert_retention_days >= 1 AND fixed_alert_retention_days <= 3650),
    ADD COLUMN audit_log_retention_days INTEGER NOT NULL DEFAULT 365
        CHECK (audit_log_retention_days >= 1 AND audit_log_retention_days <= 3650);

CREATE INDEX idx_scan_runs_failed_payload_purge
    ON scan_runs (project_id, updated_at)
    WHERE raw_payload IS NOT NULL AND status = 'failed';

CREATE INDEX idx_scan_runs_ephemeral_retention
    ON scan_runs (project_id, created_at)
    WHERE (pr_number IS NOT NULL OR tracked_branch_id IS NULL)
      AND status IN ('completed', 'failed');

CREATE INDEX idx_alerts_fixed_retention
    ON alerts (project_id, fixed_at)
    WHERE presence = 'fixed' AND fixed_at IS NOT NULL;

CREATE INDEX idx_sessions_retention_expiry
    ON sessions (sliding_expires_at, absolute_expires_at, revoked_at);

-- Preserve strict append-only immutability for all normal API/SQL operations while permitting
-- the advisory-locked retention worker to prune expired audit_logs inside a single transaction
-- via `SELECT set_config('ephor.audit_retention_purge', 'on', true)`.
-- UPDATE remains unconditionally forbidden.
CREATE OR REPLACE FUNCTION prevent_audit_log_mutation() RETURNS TRIGGER AS $$
BEGIN
    IF TG_OP = 'DELETE'
       AND current_setting('ephor.audit_retention_purge', true) = 'on'
    THEN
        RETURN OLD;
    END IF;
    RAISE EXCEPTION 'audit_logs is append-only; % is not permitted', TG_OP;
END;
$$ LANGUAGE plpgsql;
