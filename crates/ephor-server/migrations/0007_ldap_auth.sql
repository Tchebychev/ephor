-- LDAP / Active Directory authentication provider configuration and dynamic group sync state (#60).
-- Numbered 0007 intentionally to avoid collision with parallel tickets #59 (0006) and #61-#63 (0008-0010).

CREATE TABLE ldap_providers (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    slug TEXT NOT NULL UNIQUE,
    display_name TEXT NOT NULL,
    url TEXT NOT NULL,
    tls_mode TEXT NOT NULL DEFAULT 'ldaps'
        CHECK (tls_mode IN ('ldaps', 'starttls', 'insecure_dev_only')),
    ca_cert_pem TEXT,
    bind_dn TEXT NOT NULL,
    bind_password_secret_id UUID NOT NULL
        REFERENCES encrypted_secrets(id) ON DELETE RESTRICT DEFERRABLE INITIALLY DEFERRED,
    user_base_dn TEXT NOT NULL,
    user_filter_template TEXT NOT NULL
        DEFAULT '(|(uid={username})(sAMAccountName={username})(mail={username}))',
    uid_attribute TEXT NOT NULL DEFAULT 'objectGUID',
    email_attribute TEXT NOT NULL DEFAULT 'mail',
    display_name_attribute TEXT NOT NULL DEFAULT 'displayName',
    group_attribute TEXT NOT NULL DEFAULT 'memberOf',
    group_base_dn TEXT,
    group_filter TEXT,
    group_mappings_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_ldap_providers_organization_id
    ON ldap_providers (organization_id);

CREATE INDEX idx_ldap_providers_enabled
    ON ldap_providers (enabled)
    WHERE enabled = TRUE;

-- Tracks Team memberships granted by an LDAP provider so removed LDAP groups are revoked cleanly on login.
CREATE TABLE ldap_synced_team_memberships (
    provider_id UUID NOT NULL REFERENCES ldap_providers(id) ON DELETE CASCADE,
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    team_id UUID NOT NULL REFERENCES teams(id) ON DELETE CASCADE,
    synced_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (provider_id, user_id, team_id)
);

CREATE INDEX idx_ldap_synced_team_memberships_user
    ON ldap_synced_team_memberships (provider_id, user_id);

-- Tracks Organization roles granted by an LDAP provider so revoked LDAP groups downgrade/remove org access.
CREATE TABLE ldap_synced_org_roles (
    provider_id UUID NOT NULL REFERENCES ldap_providers(id) ON DELETE CASCADE,
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    synced_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (provider_id, user_id, organization_id)
);
