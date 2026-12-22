-- Store organization-managed key/value tags for each project.

CREATE TABLE project_tags (
    project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    tag_key TEXT NOT NULL CHECK (char_length(btrim(tag_key)) BETWEEN 1 AND 64),
    tag_value TEXT NOT NULL CHECK (char_length(btrim(tag_value)) BETWEEN 1 AND 256),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (project_id, tag_key)
);
