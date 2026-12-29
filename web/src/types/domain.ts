import type { components } from "../api/schema";

export type AlertBucketCounts = components["schemas"]["AlertBucketCounts"];
export type AlertBucketFilter = components["schemas"]["AlertBucketFilter"];
export type AlertDetailResponse = components["schemas"]["AlertDetailResponse"];
export type AlertEventResponse = components["schemas"]["AlertEventResponse"];
export type AlertEventType = components["schemas"]["AlertEventType"];
export type AlertListResponse = components["schemas"]["AlertListResponse"];
export type AlertPillar = components["schemas"]["AlertPillar"];
export type AlertSummary = components["schemas"]["AlertSummary"];
export type ApiErrorBody = components["schemas"]["ApiErrorBody"];
export type ApiTokenPermission = components["schemas"]["ApiTokenPermission"];
export type ApiTokenScope = components["schemas"]["ApiTokenScope"];
export type ApiTokenSummary = components["schemas"]["ApiTokenSummary"];
export type AuditLogEntry = components["schemas"]["AuditLogEntry"];
export type AuditLogPageResponse = components["schemas"]["AuditLogPageResponse"];
export type AuthMeResponse = components["schemas"]["AuthMeResponse"];
export type AuthMethod = components["schemas"]["AuthMethod"];
export type AuthModeStatus = components["schemas"]["AuthModeStatus"];
export type ConnectionTestResponse = components["schemas"]["ConnectionTestResponse"];
export type BulkDeleteProjectsRequest = components["schemas"]["BulkDeleteProjectsRequest"];
export type BulkDeleteProjectsResponse = components["schemas"]["BulkDeleteProjectsResponse"];
export type CreateSecurityGateRequest = components["schemas"]["CreateSecurityGateRequest"];
export type CreateApiTokenRequest = components["schemas"]["CreateApiTokenRequest"];
export type CreateGitHubInstallationRequest =
  components["schemas"]["CreateGitHubInstallationRequest"];
export type CreateLdapProviderRequest = components["schemas"]["CreateLdapProviderRequest"];
export type CreateLocalUserRequest = components["schemas"]["CreateLocalUserRequest"];
export type CreateOrganizationRequest = components["schemas"]["CreateOrganizationRequest"];
export type CreateOutboundWebhookRequest = components["schemas"]["CreateOutboundWebhookRequest"];
export type CreateProjectRequest = components["schemas"]["CreateProjectRequest"];
export type CreateScanJobRequest = components["schemas"]["CreateScanJobRequest"];
export type CreateScanScheduleRequest = components["schemas"]["CreateScanScheduleRequest"];
export type CreateTeamRequest = components["schemas"]["CreateTeamRequest"];
export type CreatedApiTokenResponse = components["schemas"]["CreatedApiTokenResponse"];
export type CreatedOutboundWebhookResponse = components["schemas"]["CreatedOutboundWebhookResponse"];
export type DependencyGraph = components["schemas"]["DependencyGraphSchema"];
export type DependencyPackage = components["schemas"]["DependencyPackageSchema"];
export type DependencyVulnerability = components["schemas"]["DependencyVulnerabilityResponse"];
export type ProjectDependenciesResponse = components["schemas"]["ProjectDependenciesResponse"];
export type RegistriesResponse = components["schemas"]["RegistriesResponse"];
export type RegistryResponse = components["schemas"]["RegistryResponse"];
export type RegistryEcosystem = components["schemas"]["RegistryEcosystem"];
export type CreateRegistryRequest = components["schemas"]["CreateRegistryRequest"];
export type UpdateRegistryRequest = components["schemas"]["UpdateRegistryRequest"];
export type RegistryTestResponse = components["schemas"]["RegistryTestResponse"];
export type EffectiveAlertBucket = components["schemas"]["EffectiveAlertBucket"];
export type GitHubImportableRepoResponse = components["schemas"]["GitHubImportableRepoResponse"];
export type GitHubInstallationResponse = components["schemas"]["GitHubInstallationResponse"];
export type GitHubProjectLinkResponse = components["schemas"]["GitHubProjectLinkResponse"];
export type IntegrationHealthProvider = components["schemas"]["IntegrationHealthProvider"];
export type IntegrationHealthResponse = components["schemas"]["IntegrationHealthResponse"];
export type IntegrationHealthStatus = components["schemas"]["IntegrationHealthStatus"];
export type ImportGitHubRepoItem = components["schemas"]["ImportGitHubRepoItem"];
export type ImportGitHubRepositoriesRequest =
  components["schemas"]["ImportGitHubRepositoriesRequest"];
export type ImportGitHubRepositoriesResponse =
  components["schemas"]["ImportGitHubRepositoriesResponse"];
export type GitLabAuthKind = components["schemas"]["GitLabAuthKind"];
export type GitLabBrowseProject = components["schemas"]["GitLabBrowseProject"];
export type GitLabConnectionResponse = components["schemas"]["GitLabConnectionResponse"];
export type GitLabProjectLinkResponse = components["schemas"]["GitLabProjectLinkResponse"];
export type CreateGitLabConnectionRequest = components["schemas"]["CreateGitLabConnectionRequest"];
export type UpdateGitLabConnectionRequest = components["schemas"]["UpdateGitLabConnectionRequest"];
export type ImportGitLabProjectItem = components["schemas"]["ImportGitLabProjectItem"];
export type ImportGitLabProjectsRequest = components["schemas"]["ImportGitLabProjectsRequest"];
export type ImportedGitLabProjectResponse = components["schemas"]["ImportedGitLabProjectResponse"];
export type ImportGitLabProjectsResponse = components["schemas"]["ImportGitLabProjectsResponse"];
export type ImportPublicRepositoryRequest =
  components["schemas"]["ImportPublicRepositoryRequest"];
export type ImportPublicRepositoryResponse =
  components["schemas"]["ImportPublicRepositoryResponse"];
export type LdapGroupMapping = components["schemas"]["LdapGroupMapping"];
export type LdapLoginRequest = components["schemas"]["LdapLoginRequest"];
export type LdapProviderResponse = components["schemas"]["LdapProviderResponse"];
export type LdapTestConnectionResponse = components["schemas"]["LdapTestConnectionResponse"];
export type LdapTlsMode = components["schemas"]["LdapTlsMode"];
export type LoginRequest = components["schemas"]["LoginRequest"];
export type Organization = components["schemas"]["Organization"];
export type OrganizationActiveScanJobsResponse =
  components["schemas"]["OrganizationActiveScanJobsResponse"];
export type OrganizationMemberResponse = components["schemas"]["OrganizationMemberResponse"];
export type OrganizationScanScheduleRequest =
  components["schemas"]["OrganizationScanScheduleRequest"];
export type OrganizationScanScheduleResponse =
  components["schemas"]["OrganizationScanScheduleResponse"];
export type OutboundWebhookResponse = components["schemas"]["OutboundWebhookResponse"];
export type PreviewScanScheduleRequest = components["schemas"]["PreviewScanScheduleRequest"];
export type PreviewScanScheduleResponse = components["schemas"]["PreviewScanScheduleResponse"];
export type ProjectResponse = components["schemas"]["ProjectResponse"];
export type PublicScmProbeRequest = components["schemas"]["PublicScmProbeRequest"];
export type PublicScmProbeResponse = components["schemas"]["PublicScmProbeResponse"];
export type PublicScmProvider = components["schemas"]["PublicScmProvider"];
export type PublicScmQuotaChannel = components["schemas"]["PublicScmQuotaChannel"];
export type PublicScmQuotaStatus = components["schemas"]["PublicScmQuotaStatus"];
export type PublicScmSettingsResponse = components["schemas"]["PublicScmSettingsResponse"];
export type RemoteGitReference = components["schemas"]["RemoteGitReference"];
export type PublicAuthProvider = components["schemas"]["PublicAuthProvider"];
export type PublicLdapProvider = components["schemas"]["PublicLdapProvider"];
export type QualityGateOverview = components["schemas"]["QualityGateOverview"];
export type QualityGateSeverity = components["schemas"]["QualityGateSeverity"];
export type QualityGateStatus = components["schemas"]["QualityGateStatus"];
export type SecurityGateCondition = components["schemas"]["SecurityGateCondition"];
export type SecurityGateConditionLogic = components["schemas"]["SecurityGateConditionLogic"];
export type SecurityGateExpression = components["schemas"]["SecurityGateExpression"];
export type SecurityGateExpressionNode = components["schemas"]["SecurityGateExpressionNode"];
export type SecurityGatePillar = components["schemas"]["SecurityGatePillar"];
export type SecurityGateResponse = components["schemas"]["SecurityGateResponse"];
export type RbacRole = components["schemas"]["RbacRole"];
export type ScanJobLogLevel = components["schemas"]["ScanJobLogLevel"];
export type ScanJobLogResponse = components["schemas"]["ScanJobLogResponse"];
export type ScanJobResponse = components["schemas"]["ScanJobResponse"];
export type ScanJobStatus = components["schemas"]["ScanJobStatus"];
export type ScanJobTrigger = components["schemas"]["ScanJobTrigger"];
export type ScanScheduleResponse = components["schemas"]["ScanScheduleResponse"];
export type ScannedGitReference = components["schemas"]["ScannedGitReference"];
export type ScannedGitReferencesPage = components["schemas"]["ScannedGitReferencesPage"];
export type SetDefaultSecurityGateRequest = components["schemas"]["SetDefaultSecurityGateRequest"];
export type SetDefaultSecurityGateResponse = components["schemas"]["SetDefaultSecurityGateResponse"];
export type Team = components["schemas"]["Team"];
export type TeamDetailResponse = components["schemas"]["TeamDetailResponse"];
export type TriageAlertRequest = components["schemas"]["TriageAlertRequest"];
export type TriageDecisionKind = components["schemas"]["TriageDecisionKind"];

export type UpdateGitHubInstallationRequest =
  components["schemas"]["UpdateGitHubInstallationRequest"];
export type UpdateGitHubProjectLinkRequest =
  components["schemas"]["UpdateGitHubProjectLinkRequest"];
export type UpdateLdapProviderRequest = components["schemas"]["UpdateLdapProviderRequest"];
export type UpdateOrganizationRequest = components["schemas"]["UpdateOrganizationRequest"];
export type UpdateSecurityGateRequest = components["schemas"]["UpdateSecurityGateRequest"];
export type UpdateOutboundWebhookRequest = components["schemas"]["UpdateOutboundWebhookRequest"];
export type UpdateProjectRequest = components["schemas"]["UpdateProjectRequest"];
export type UpdatePublicScmSettingsRequest =
  components["schemas"]["UpdatePublicScmSettingsRequest"];
export type UpdateScanScheduleRequest = components["schemas"]["UpdateScanScheduleRequest"];
export type UpdatedOutboundWebhookResponse = components["schemas"]["UpdatedOutboundWebhookResponse"];
export type UserSummary = components["schemas"]["UserSummary"];
export type WebhookDeliveryListResponse = components["schemas"]["WebhookDeliveryListResponse"];
export type WebhookDeliveryResponse = components["schemas"]["WebhookDeliveryResponse"];
export type WebhookDeliveryStatus = components["schemas"]["WebhookDeliveryStatus"];
export type WebhookEventType = components["schemas"]["WebhookEventType"];
export type GitReferenceInventoryItem = components["schemas"]["GitReferenceInventoryItem"];
export type GitReferenceInventoryResponse = components["schemas"]["GitReferenceInventoryResponse"];
export type GitReferenceScanStatus = components["schemas"]["GitReferenceScanStatus"];

export function gitReferenceLabel(gitRef: string): string {
  if (gitRef.startsWith("refs/tags/")) return `Tag : ${gitRef.slice("refs/tags/".length)}`;
  if (gitRef.startsWith("refs/heads/")) return `Branche : ${gitRef.slice("refs/heads/".length)}`;
  return gitRef;
}

export function scmProviderLabel(provider: string | null | undefined): string | null {
  switch (provider) {
    case "github":
      return "GitHub / GHES";
    case "gitlab":
      return "GitLab";
    default:
      return null;
  }
}

const ROLE_WEIGHT: Record<RbacRole, number> = {
  viewer: 1,
  developer: 2,
  security_lead: 3,
  admin: 4,
};

export function roleSatisfies(actual: RbacRole | null | undefined, minimum: RbacRole): boolean {
  if (!actual) return false;
  return ROLE_WEIGHT[actual] >= ROLE_WEIGHT[minimum];
}

export function roleLabel(role: RbacRole | null | undefined): string {
  switch (role) {
    case "admin":
      return "Admin";
    case "security_lead":
      return "SecurityLead";
    case "developer":
      return "Developer";
    case "viewer":
      return "Viewer";
    default:
      return "Member";
  }
}

export function effectiveOrgRole(me: AuthMeResponse, orgId: string): RbacRole | null {
  const grant = me.organization_roles.find((r) => r.organization_id === orgId);
  return grant?.role ?? null;
}

export function effectiveProjectRole(
  me: AuthMeResponse,
  orgId: string,
  projectId: string,
): RbacRole | null {
  const orgRole = effectiveOrgRole(me, orgId);
  const projGrant = me.project_roles.find((r) => r.project_id === projectId);
  const projRole = projGrant?.role ?? null;
  if (!orgRole) return projRole;
  if (!projRole) return orgRole;
  return ROLE_WEIGHT[orgRole] >= ROLE_WEIGHT[projRole] ? orgRole : projRole;
}

export function highestRoleInOrg(me: AuthMeResponse, org: Organization): RbacRole | null {
  let best = effectiveOrgRole(me, org.id);
  for (const grant of me.project_roles) {
    if (grant.organization_slug !== org.slug) continue;
    if (!best || ROLE_WEIGHT[grant.role] > ROLE_WEIGHT[best]) {
      best = grant.role;
    }
  }
  return best;
}

export function canTriageAcceptedRisk(
  org: Organization | undefined,
  role: RbacRole | null,
): boolean {
  if (!role) return false;
  if (role === "admin" || role === "security_lead") return true;
  if (role === "developer") return Boolean(org?.allow_developer_accepted_risk);
  return false;
}

export function extractCweOrCve(metadata: unknown): string | null {
  if (!metadata || typeof metadata !== "object") return null;
  const obj = metadata as Record<string, unknown>;
  for (const key of ["cve", "CVE", "cwe", "CWE", "advisory_id", "ghsa"]) {
    const val = obj[key];
    if (typeof val === "string" && val.trim()) return val.trim();
    if (Array.isArray(val) && typeof val[0] === "string" && val[0].trim()) {
      return val[0].trim();
    }
  }
  return null;
}

export function formatTimestamp(iso: string | null | undefined): string {
  if (!iso) return "—";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleString("fr-FR", {
    year: "numeric",
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
  });
}

export function formatShortDate(iso: string | null | undefined): string {
  if (!iso) return "—";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleDateString("fr-FR", {
    year: "numeric",
    month: "2-digit",
    day: "2-digit",
  });
}
