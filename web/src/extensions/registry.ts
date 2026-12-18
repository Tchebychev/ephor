import type { ComponentType } from "react";
import type { LucideIcon } from "lucide-react";
import { Building2, FolderKanban, KeyRound, ScrollText, Webhook } from "lucide-react";

import type { AuthMeResponse, AuthModeStatus, Organization, RbacRole } from "../types/domain";
import { OrganizationsTeamsTab } from "../components/admin/OrganizationsTeamsTab";
import { ProjectsTab } from "../components/admin/ProjectsTab";
import { ApiTokensTab } from "../components/admin/ApiTokensTab";
import { AuditLogTab } from "../components/admin/AuditLogTab";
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
    id: "audit",
    label: "AuditLog",
    shortLabel: "AuditLog",
    icon: ScrollText,
    minRole: "admin",
    component: AuditLogTab,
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

export const AUTH_PROVIDER_EXTENSIONS: AuthProviderExtension[] = [];
