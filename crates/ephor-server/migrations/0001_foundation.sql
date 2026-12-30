-- Foundation schema: multi-organization hierarchy, project tags, tracked Git references,
-- organization-owned Security Gates, and the PostgreSQL SKIP LOCKED job queue.

CREATE TABLE organizations (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    slug TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL,
    allow_developer_accepted_risk BOOLEAN NOT NULL DEFAULT FALSE,
    quality_gate_min_severity TEXT NOT NULL DEFAULT 'high'
        CHECK (quality_gate_min_severity IN ('info', 'low', 'medium', 'high', 'critical')),
    default_security_gate_id UUID,
    failed_payload_retention_days INTEGER NOT NULL DEFAULT 7
        CHECK (failed_payload_retention_days BETWEEN 1 AND 3650),
    ephemeral_scan_retention_days INTEGER NOT NULL DEFAULT 90
        CHECK (ephemeral_scan_retention_days BETWEEN 1 AND 3650),
    fixed_alert_retention_days INTEGER NOT NULL DEFAULT 365
        CHECK (fixed_alert_retention_days BETWEEN 1 AND 3650),
    audit_log_retention_days INTEGER NOT NULL DEFAULT 365
        CHECK (audit_log_retention_days BETWEEN 1 AND 3650),
    revoked_api_token_retention_days INTEGER NOT NULL DEFAULT 90
        CHECK (revoked_api_token_retention_days BETWEEN 1 AND 3650),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE teams (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    slug TEXT NOT NULL,
    name TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (organization_id, slug)
);

CREATE TABLE projects (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    slug TEXT NOT NULL,
    name TEXT NOT NULL,
    subpath TEXT,
    default_branch TEXT NOT NULL DEFAULT 'main',
    scm_provider TEXT,
    scm_external_repo_id TEXT,
    scm_repo_full_name TEXT,
    quality_gate_min_severity TEXT
        CHECK (
            quality_gate_min_severity IS NULL
            OR quality_gate_min_severity IN ('info', 'low', 'medium', 'high', 'critical')
        ),
    security_gate_id UUID,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (organization_id, slug)
);

CREATE INDEX idx_projects_scm_binding
    ON projects (organization_id, scm_provider, scm_external_repo_id)
    WHERE scm_provider IS NOT NULL AND scm_external_repo_id IS NOT NULL;

CREATE TABLE project_tags (
    project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    tag_key TEXT NOT NULL CHECK (char_length(btrim(tag_key)) BETWEEN 1 AND 64),
    tag_value TEXT NOT NULL CHECK (char_length(btrim(tag_value)) BETWEEN 1 AND 256),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (project_id, tag_key)
);

CREATE TABLE team_project_roles (
    team_id UUID NOT NULL REFERENCES teams(id) ON DELETE CASCADE,
    project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    role TEXT NOT NULL CHECK (role IN ('admin', 'security_lead', 'developer', 'viewer')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (team_id, project_id)
);

CREATE INDEX idx_team_project_roles_project_id
    ON team_project_roles (project_id);

CREATE TABLE tracked_branches (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    ref_kind TEXT NOT NULL DEFAULT 'branch',
    name TEXT NOT NULL,
    is_default BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT tracked_branches_ref_kind_check
        CHECK (ref_kind IN ('branch', 'tag') AND (NOT is_default OR ref_kind = 'branch')),
    CONSTRAINT tracked_branches_project_kind_name_key
        UNIQUE (project_id, ref_kind, name)
);

CREATE UNIQUE INDEX idx_tracked_branches_one_default
    ON tracked_branches (project_id)
    WHERE is_default;

CREATE TABLE security_gates (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    name TEXT NOT NULL CHECK (char_length(btrim(name)) BETWEEN 1 AND 64),
    conditions JSONB NOT NULL CHECK (jsonb_typeof(conditions) = 'array'),
    condition_logic TEXT NOT NULL DEFAULT 'or'
        CHECK (condition_logic IN ('and', 'or')),
    expression JSONB NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (organization_id, id),
    CONSTRAINT chk_security_gates_expression_shape CHECK (
        jsonb_typeof(expression) = 'object'
        AND expression ? 'operator'
        AND expression->>'operator' IN ('and', 'or')
        AND expression ? 'children'
        AND jsonb_typeof(expression->'children') = 'array'
    )
);

CREATE UNIQUE INDEX idx_security_gates_organization_name
    ON security_gates (organization_id, lower(name));

ALTER TABLE organizations
    ADD CONSTRAINT fk_organizations_default_security_gate
    FOREIGN KEY (id, default_security_gate_id)
    REFERENCES security_gates (organization_id, id)
    DEFERRABLE INITIALLY DEFERRED;

ALTER TABLE projects
    ADD CONSTRAINT fk_projects_security_gate
    FOREIGN KEY (organization_id, security_gate_id)
    REFERENCES security_gates (organization_id, id)
    DEFERRABLE INITIALLY DEFERRED;

CREATE FUNCTION security_gate_expression_from_legacy(
    legacy_conditions JSONB,
    legacy_condition_logic TEXT
) RETURNS JSONB
LANGUAGE SQL
IMMUTABLE
STRICT
AS $$
    SELECT jsonb_build_object(
        'operator', legacy_condition_logic,
        'children', COALESCE(
            jsonb_agg(
                jsonb_build_object(
                    'type', 'condition',
                    'condition', item.condition_json
                )
                ORDER BY item.ordinal
            ),
            '[]'::jsonb
        )
    )
    FROM jsonb_array_elements(legacy_conditions) WITH ORDINALITY
        AS item(condition_json, ordinal)
$$;

CREATE FUNCTION sync_security_gate_expression_from_legacy() RETURNS TRIGGER AS $$
BEGIN
    IF TG_OP = 'INSERT' THEN
        IF NEW.expression IS NULL THEN
            NEW.expression := security_gate_expression_from_legacy(
                NEW.conditions,
                NEW.condition_logic
            );
        END IF;
        RETURN NEW;
    END IF;

    IF NEW.expression IS NOT DISTINCT FROM OLD.expression
       AND (
           NEW.conditions IS DISTINCT FROM OLD.conditions
           OR NEW.condition_logic IS DISTINCT FROM OLD.condition_logic
       ) THEN
        IF EXISTS (
            SELECT 1
            FROM jsonb_array_elements(
                COALESCE(OLD.expression->'children', '[]'::jsonb)
            ) AS item(child)
            WHERE item.child->>'type' = 'group'
        ) THEN
            RAISE EXCEPTION
                'nested Security Gate expression requires an expression-aware update'
                USING ERRCODE = 'check_violation';
        END IF;

        NEW.expression := security_gate_expression_from_legacy(
            NEW.conditions,
            NEW.condition_logic
        );
    END IF;

    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER trg_sync_security_gate_expression_from_legacy
    BEFORE INSERT OR UPDATE OF conditions, condition_logic ON security_gates
    FOR EACH ROW
    EXECUTE FUNCTION sync_security_gate_expression_from_legacy();

CREATE FUNCTION ensure_organization_default_security_gate() RETURNS TRIGGER AS $$
DECLARE
    gate_name TEXT := 'Default (' || upper(NEW.quality_gate_min_severity) || ')';
    gate_conditions JSONB := jsonb_build_array(
        jsonb_build_object(
            'type', 'severity_threshold',
            'pillar', 'sast',
            'minimum_severity', NEW.quality_gate_min_severity
        ),
        jsonb_build_object(
            'type', 'severity_threshold',
            'pillar', 'sca',
            'minimum_severity', NEW.quality_gate_min_severity
        ),
        jsonb_build_object(
            'type', 'severity_threshold',
            'pillar', 'secrets',
            'minimum_severity', NEW.quality_gate_min_severity
        )
    );
    gate_id UUID;
BEGIN
    IF NEW.default_security_gate_id IS NOT NULL THEN
        RETURN NEW;
    END IF;

    INSERT INTO security_gates (organization_id, name, conditions, condition_logic, expression)
    VALUES (
        NEW.id,
        gate_name,
        gate_conditions,
        'or',
        security_gate_expression_from_legacy(gate_conditions, 'or')
    )
    ON CONFLICT DO NOTHING
    RETURNING id INTO gate_id;

    IF gate_id IS NULL THEN
        SELECT id INTO gate_id
        FROM security_gates
        WHERE organization_id = NEW.id AND lower(name) = lower(gate_name);
    END IF;
    IF gate_id IS NULL THEN
        RAISE EXCEPTION 'failed to create default Security Gate for organization %', NEW.id;
    END IF;

    UPDATE organizations
    SET default_security_gate_id = gate_id
    WHERE id = NEW.id;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER trg_organization_default_security_gate
    AFTER INSERT ON organizations
    FOR EACH ROW
    EXECUTE FUNCTION ensure_organization_default_security_gate();

CREATE TABLE jobs (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    queue TEXT NOT NULL DEFAULT 'core'
        CHECK (queue IN ('core', 'scanner')),
    job_type TEXT NOT NULL,
    payload JSONB NOT NULL DEFAULT '{}'::jsonb,
    status TEXT NOT NULL DEFAULT 'pending'
        CHECK (status IN ('pending', 'running', 'completed', 'dead_letter')),
    attempts INTEGER NOT NULL DEFAULT 0,
    max_attempts INTEGER NOT NULL DEFAULT 5 CHECK (max_attempts > 0),
    run_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    locked_at TIMESTAMPTZ,
    locked_by TEXT,
    last_error TEXT,
    completed_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_jobs_status_run_at
    ON jobs (status, run_at, created_at);

CREATE INDEX idx_jobs_queue_status_run_at
    ON jobs (queue, status, run_at, created_at);
