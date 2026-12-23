-- Private package registries used by the opt-in dependency resolution of server ScanJobs (#105).
CREATE TABLE registry_resolution (
    organization_id UUID PRIMARY KEY REFERENCES organizations(id) ON DELETE CASCADE,
    enabled BOOLEAN NOT NULL DEFAULT FALSE,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE package_registries (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    ecosystem TEXT NOT NULL CHECK (ecosystem IN ('maven', 'go')),
    name TEXT NOT NULL CHECK (char_length(btrim(name)) > 0),
    url TEXT NOT NULL CHECK (char_length(btrim(url)) > 0),
    username TEXT,
    secret_id UUID REFERENCES encrypted_secrets(id) ON DELETE SET NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (organization_id, ecosystem, name)
);
