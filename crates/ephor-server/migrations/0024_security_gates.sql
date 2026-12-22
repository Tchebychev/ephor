CREATE TABLE security_gates (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    name TEXT NOT NULL CHECK (char_length(btrim(name)) BETWEEN 1 AND 64),
    conditions JSONB NOT NULL CHECK (jsonb_typeof(conditions) = 'array'),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (organization_id, id)
);

CREATE UNIQUE INDEX idx_security_gates_organization_name
    ON security_gates (organization_id, lower(name));

ALTER TABLE organizations
    ADD COLUMN default_security_gate_id UUID;

ALTER TABLE projects
    ADD COLUMN security_gate_id UUID;

WITH inserted_gates AS (
    INSERT INTO security_gates (organization_id, name, conditions)
    SELECT
        o.id,
        'Default (' || upper(o.quality_gate_min_severity) || ')',
        jsonb_build_array(
            jsonb_build_object(
                'type', 'severity_threshold',
                'pillar', 'sast',
                'minimum_severity', o.quality_gate_min_severity
            ),
            jsonb_build_object(
                'type', 'severity_threshold',
                'pillar', 'sca',
                'minimum_severity', o.quality_gate_min_severity
            ),
            jsonb_build_object(
                'type', 'severity_threshold',
                'pillar', 'secrets',
                'minimum_severity', o.quality_gate_min_severity
            )
        )
    FROM organizations o
    RETURNING organization_id, id
)
UPDATE organizations o
SET default_security_gate_id = inserted_gates.id
FROM inserted_gates
WHERE o.id = inserted_gates.organization_id;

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

CREATE FUNCTION ensure_organization_default_security_gate() RETURNS TRIGGER AS $$
DECLARE
    gate_name TEXT := 'Default (' || upper(NEW.quality_gate_min_severity) || ')';
    gate_id UUID;
BEGIN
    IF NEW.default_security_gate_id IS NOT NULL THEN
        RETURN NEW;
    END IF;

    INSERT INTO security_gates (organization_id, name, conditions)
    VALUES (
        NEW.id,
        gate_name,
        jsonb_build_array(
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
        )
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
