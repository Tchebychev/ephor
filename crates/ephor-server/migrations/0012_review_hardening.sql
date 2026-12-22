-- Two-axis review hardening:
-- 1. Track OIDC-managed Team memberships and Organization roles so OIDC SSO logins
--    never wipe manually assigned roles when group_mappings is empty or partial.
-- 2. Replace global UNIQUE on github_project_links.repository_id and
--    gitlab_project_links.gitlab_project_id with connection/installation-scoped
--    non-unique indexes supporting multi-instance GHES/Self-Managed GitLab and
--    monorepo subpath projects.

CREATE TABLE oidc_synced_team_memberships (
    provider_id UUID NOT NULL REFERENCES oidc_providers(id) ON DELETE CASCADE,
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    team_id UUID NOT NULL REFERENCES teams(id) ON DELETE CASCADE,
    synced_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (provider_id, user_id, team_id)
);

CREATE INDEX idx_oidc_synced_team_memberships_user
    ON oidc_synced_team_memberships (provider_id, user_id);

CREATE TABLE oidc_synced_org_roles (
    provider_id UUID NOT NULL REFERENCES oidc_providers(id) ON DELETE CASCADE,
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    synced_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (provider_id, user_id, organization_id)
);

ALTER TABLE github_project_links
    DROP CONSTRAINT IF EXISTS github_project_links_repository_id_key;

CREATE INDEX idx_github_project_links_installation_repo
    ON github_project_links (installation_id, repository_id);

ALTER TABLE gitlab_project_links
    DROP CONSTRAINT IF EXISTS gitlab_project_links_gitlab_project_id_key;

CREATE INDEX idx_gitlab_project_links_connection_project
    ON gitlab_project_links (connection_id, gitlab_project_id);
