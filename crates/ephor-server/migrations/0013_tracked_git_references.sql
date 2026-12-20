-- Preserve existing scope IDs and treat legacy rows as branches.
ALTER TABLE tracked_branches
    ADD COLUMN ref_kind TEXT NOT NULL DEFAULT 'branch',
    ADD CONSTRAINT tracked_branches_ref_kind_check
        CHECK (ref_kind IN ('branch', 'tag') AND (NOT is_default OR ref_kind = 'branch')),
    DROP CONSTRAINT tracked_branches_project_id_name_key,
    ADD CONSTRAINT tracked_branches_project_kind_name_key UNIQUE (project_id, ref_kind, name);

CREATE INDEX idx_scan_runs_completed_reference
    ON scan_runs (project_id, tracked_branch_id, created_at DESC, id DESC)
    WHERE status = 'completed' AND pr_number IS NULL AND tracked_branch_id IS NOT NULL;
