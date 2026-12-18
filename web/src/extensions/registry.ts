import type { ComponentType } from "react";
import type { LucideIcon } from "lucide-react";
import {
  Building2,
  FolderKanban,
  GitBranch,
  KeyRound,
  ScrollText,
  Server,
  Shield,
  Webhook,
} from "lucide-react";

import type { AuthMeResponse, AuthModeStatus, Organization, RbacRole } from "../types/domain";
import { OrganizationsTeamsTab } from "../components/admin/OrganizationsTeamsTab";
import { ProjectsTab } from "../components/admin/ProjectsTab";
import { ApiTokensTab } from "../components/admin/ApiTokensTab";
import { AuditLogTab } from "../components/admin/AuditLogTab";
import { GitHubIntegrationTab } from "../components/admin/GitHubIntegrationTab";
import { GitLabIntegrationTab } from "../components/admin/GitLabIntegrationTab";
import { LdapAdminTab } from "../components/admin/LdapAdminTab";
import { LdapLoginExtension } from "../components/auth/LdapLoginExtension";
import { SsoOidcTab } from "../components/admin/SsoOidcTab";
import { OidcLoginButtons } from "../components/auth/OidcLoginButtons";
import { WebhooksTab } from "../components/admin/WebhooksTab";

/**
 * Props injected into every Admin tab module registered in `ADMIN_TABS`.
 * Wave 6 integrations (#59 SSO, #60 LDAP, #61 GitHub, #62 GitLab, #63 Webhooks)
 * append new entries to `ADMIN_TABS` without modifying core layout components.
 */
export interface AdminTabProps {
  me: AuthMeResponse;
  organization: Organization;
  onSelectOrganization: (orgSlug: string) => void;
}

export interface AdminTabDefinition {
  id: string;
  label: string;
  shortLabel: string;
  icon: LucideIcon;
  minRole: RbacRole;
  component: ComponentType<AdminTabProps>;
}

export interface AuthExtensionProps {
  authModes: AuthModeStatus;
  onAuthenticated: (me: AuthMeResponse) => void;
}

/**
 * Extension point for future SSO (#59 OIDC) and LDAP (#60) login methods on `LoginPage`.
 */
export interface AuthProviderExtension {
  id: string;
  label: string;
  isEnabled: (modes: AuthModeStatus) => boolean;
  component: ComponentType<AuthExtensionProps>;
}

export const ADMIN_TABS: AdminTabDefinition[] = [
  {
    id: "organizations",
    label: "Organizations & Teams",
    shortLabel: "Orgs & Teams",
    icon: Building2,
    minRole: "admin",
    component: OrganizationsTeamsTab,
  },
  {
    id: "projects",
    label: "Projects",
    shortLabel: "Projects",
    icon: FolderKanban,
    minRole: "security_lead",
    component: ProjectsTab,
  },
  {
    id: "tokens",
    label: "API Tokens",
    shortLabel: "API Tokens",
    icon: KeyRound,
    minRole: "security_lead",
    component: ApiTokensTab,
  },
  {
    id: "gitlab",
    label: "GitLab & Import",
    shortLabel: "GitLab",
    icon: GitBranch,
    minRole: "security_lead",
    component: GitLabIntegrationTab,
  },
  {
    id: "ldap",
    label: "LDAP / AD",
    shortLabel: "LDAP / AD",
    icon: Server,
    minRole: "admin",
    component: LdapAdminTab,
  },
  {
    id: "audit",
    label: "AuditLog",
    shortLabel: "AuditLog",
    icon: ScrollText,
    minRole: "admin",
    component: AuditLogTab,
  },
  {
    id: "github",
    label: "GitHub & GHES",
    shortLabel: "GitHub",
    icon: GitBranch,
    minRole: "security_lead",
    component: GitHubIntegrationTab,
  },
  {
    id: "sso",
    label: "SSO (OIDC)",
    shortLabel: "SSO",
    icon: Shield,
    minRole: "admin",
    component: SsoOidcTab,
  },
  {
    id: "webhooks",
    label: "Webhooks & DLQ",
    shortLabel: "Webhooks",
    icon: Webhook,
    minRole: "admin",
    component: WebhooksTab,
  },
];

export const AUTH_PROVIDER_EXTENSIONS: AuthProviderExtension[] = [
  {
    id: "oidc",
    label: "SSO (OIDC)",
    isEnabled: (modes) => modes.oidc_enabled,
    component: OidcLoginButtons,
  },
  {
    id: "ldap",
    label: "LDAP / AD",
    isEnabled: (modes) => modes.ldap_enabled,
    component: LdapLoginExtension,
  },
];
