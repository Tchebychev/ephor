-- Opt-in server-side scanning flag per SCM integration (ADR 0008).
-- Disabled by default so Push-only deployments never require repository read permissions.

ALTER TABLE gitlab_connections
    ADD COLUMN server_scan_enabled BOOLEAN NOT NULL DEFAULT FALSE;

ALTER TABLE github_installations
    ADD COLUMN server_scan_enabled BOOLEAN NOT NULL DEFAULT FALSE;
