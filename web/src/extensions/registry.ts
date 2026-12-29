import type { ComponentType } from "react";
import type { LucideIcon } from "lucide-react";
import {
  Building2,
  CalendarClock,
  Activity,
  FolderKanban,
  GitBranch,
  KeyRound,
  Package,
  ScrollText,
  Server,
  Shield,
  Webhook,
} from "lucide-react";

import {
  effectiveOrgRole,
  highestRoleInOrg,
  roleSatisfies,
  type AuthMeResponse,
  type AuthModeStatus,
  type Organization,
  type RbacRole,
} from "../types/domain";
import { OrganizationsTeamsTab } from "../components/admin/OrganizationsTeamsTab";
import { ProjectsTab } from "../components/admin/ProjectsTab";
import { ApiTokensTab } from "../components/admin/ApiTokensTab";
import { AuditLogTab } from "../components/admin/AuditLogTab";
import { GitHubIntegrationTab } from "../components/admin/GitHubIntegrationTab";
import { GitLabIntegrationTab } from "../components/admin/GitLabIntegrationTab";
import { LdapAdminTab } from "../components/admin/LdapAdminTab";
import { LdapLoginExtension } from "../components/auth/LdapLoginExtension";
import { SsoOidcTab } from "../components/admin/SsoOidcTab";
import { SecurityGatesTab } from "../components/admin/SecurityGatesTab";
import { OidcLoginButtons } from "../components/auth/OidcLoginButtons";
import { RegistriesTab } from "../components/admin/RegistriesTab";
import { WebhooksTab } from "../components/admin/WebhooksTab";
import { OrganizationScanSchedulesTab } from "../components/admin/OrganizationScanSchedulesTab";
import { ScannerOperationsTab } from "../components/admin/ScannerOperationsTab";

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

export type AdminCategoryId = "organization" | "scm" | "identity" | "governance";

export interface AdminCategoryDefinition {
  id: AdminCategoryId;
  label: string;
}

export const ADMIN_CATEGORIES: AdminCategoryDefinition[] = [
  { id: "organization", label: "Organisation" },
  { id: "scm", label: "Intégrations SCM" },
  { id: "identity", label: "Identité & Accès" },
  { id: "governance", label: "Automatisations & Audit" },
];

export interface AdminTabDefinition {
  id: string;
  category: AdminCategoryId;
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
  // 1. Organisation
  {
    id: "organizations",
    category: "organization",
    label: "Organizations & Teams",
    shortLabel: "Orgs & Teams",
    icon: Building2,
    minRole: "admin",
    component: OrganizationsTeamsTab,
  },
  {
    id: "projects",
    category: "organization",
    label: "Projects",
    shortLabel: "Projects",
    icon: FolderKanban,
    minRole: "security_lead",
    component: ProjectsTab,
  },
  {
    id: "registries",
    category: "organization",
    label: "Registres de paquets",
    shortLabel: "Registres",
    icon: Package,
    minRole: "admin",
    component: RegistriesTab,
  },
  // 2. Intégrations SCM
  {
    id: "github",
    category: "scm",
    label: "GitHub & GHES",
    shortLabel: "GitHub",
    icon: GitBranch,
    minRole: "security_lead",
    component: GitHubIntegrationTab,
  },
  {
    id: "gitlab",
    category: "scm",
    label: "GitLab & Import",
    shortLabel: "GitLab",
    icon: GitBranch,
    minRole: "security_lead",
    component: GitLabIntegrationTab,
  },
  // 3. Identité & Accès
  {
    id: "sso",
    category: "identity",
    label: "SSO (OIDC)",
    shortLabel: "SSO (OIDC)",
    icon: Shield,
    minRole: "admin",
    component: SsoOidcTab,
  },
  {
    id: "ldap",
    category: "identity",
    label: "LDAP / AD",
    shortLabel: "LDAP / AD",
    icon: Server,
    minRole: "admin",
    component: LdapAdminTab,
  },
  {
    id: "tokens",
    category: "identity",
    label: "API Tokens",
    shortLabel: "API Tokens",
    icon: KeyRound,
    minRole: "viewer",
    component: ApiTokensTab,
  },
  // 4. Automatisations & Audit
  {
    id: "security-gates",
    category: "governance",
    label: "Security Gates",
    shortLabel: "Security Gates",
    icon: Shield,
    minRole: "admin",
    component: SecurityGatesTab,
  },
  {
    id: "scan-schedules",
    category: "governance",
    label: "Planifications de ScanJobs",
    shortLabel: "Planifications",
    icon: CalendarClock,
    minRole: "security_lead",
    component: OrganizationScanSchedulesTab,
  },
  {
    id: "scan-jobs",
    category: "governance",
    label: "Analyses serveur",
    shortLabel: "Analyses",
    icon: Activity,
    minRole: "admin",
    component: ScannerOperationsTab,
  },
  {
    id: "webhooks",
    category: "governance",
    label: "Webhooks & DLQ",
    shortLabel: "Webhooks",
    icon: Webhook,
    minRole: "admin",
    component: WebhooksTab,
  },
  {
    id: "audit",
    category: "governance",
    label: "AuditLog",
    shortLabel: "AuditLog",
    icon: ScrollText,
    minRole: "admin",
    component: AuditLogTab,
  },
];

export function getVisibleAdminTabs(me: AuthMeResponse, organization: Organization) {
  const userRole = highestRoleInOrg(me, organization);
  const organizationRole = effectiveOrgRole(me, organization.id);
  return ADMIN_TABS.filter((tab) =>
    tab.id === "scan-jobs"
      ? organizationRole === "admin"
      : roleSatisfies(userRole, tab.minRole),
  );
}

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
