ALTER TABLE security_gates
    ADD COLUMN condition_logic TEXT NOT NULL DEFAULT 'or'
        CHECK (condition_logic IN ('and', 'or'));
