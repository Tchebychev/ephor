-- Latest dependency graphs per tracked Git reference (spec #75).

CREATE TABLE dependency_snapshots (
    tracked_branch_id UUID PRIMARY KEY REFERENCES tracked_branches(id) ON DELETE CASCADE,
    project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    scan_run_id UUID NULL REFERENCES scan_runs(id) ON DELETE SET NULL,
    commit_sha TEXT NOT NULL,
    graphs JSONB NOT NULL,
    package_count INTEGER NOT NULL CHECK (package_count >= 0),
    collected_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX idx_dependency_snapshots_project
    ON dependency_snapshots (project_id);
