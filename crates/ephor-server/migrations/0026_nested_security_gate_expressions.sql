ALTER TABLE security_gates
    ADD COLUMN expression JSONB;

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

UPDATE security_gates
SET expression = security_gate_expression_from_legacy(conditions, condition_logic);

ALTER TABLE security_gates
    ALTER COLUMN expression SET NOT NULL,
    ADD CONSTRAINT chk_security_gates_expression_shape CHECK (
        jsonb_typeof(expression) = 'object'
        AND expression ? 'operator'
        AND expression->>'operator' IN ('and', 'or')
        AND expression ? 'children'
        AND jsonb_typeof(expression->'children') = 'array'
    );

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
