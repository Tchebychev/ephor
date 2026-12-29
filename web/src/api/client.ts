import type {
  AlertBucketFilter,
  AlertDetailResponse,
  AlertEventResponse,
  AlertListResponse,
  AlertPillar,
  ApiErrorBody,
  ApiTokenSummary,
  AuditLogEntry,
  AuditLogPageResponse,
  AuthMeResponse,
  AuthModeStatus,
  BulkDeleteProjectsRequest,
  BulkDeleteProjectsResponse,
  ConnectionTestResponse,
  CreateApiTokenRequest,
  CreateGitHubInstallationRequest,
  CreateGitLabConnectionRequest,
  CreateLdapProviderRequest,
  CreateLocalUserRequest,
  CreateOrganizationRequest,
  CreateOutboundWebhookRequest,
  CreateProjectRequest,
  CreateSecurityGateRequest,
  CreateScanJobRequest,
  CreateScanScheduleRequest,
  CreateTeamRequest,
  CreatedApiTokenResponse,
  CreatedOutboundWebhookResponse,
  GitReferenceInventoryResponse,
  GitHubImportableRepoResponse,
  GitHubInstallationResponse,
  GitHubProjectLinkResponse,
  GitLabBrowseProject,
  GitLabConnectionResponse,
  GitLabProjectLinkResponse,
  ImportGitHubRepositoriesRequest,
  ImportGitHubRepositoriesResponse,
  ImportGitLabProjectsRequest,
  ImportGitLabProjectsResponse,
  ImportPublicRepositoryRequest,
  ImportPublicRepositoryResponse,
  IntegrationHealthResponse,
  LdapLoginRequest,
  LdapProviderResponse,
  LdapTestConnectionResponse,
  LoginRequest,
  Organization,
  OrganizationActiveScanJobsResponse,
  OrganizationMemberResponse,
  OrganizationScanScheduleRequest,
  OrganizationScanScheduleResponse,
  OutboundWebhookResponse,
  PreviewScanScheduleRequest,
  PreviewScanScheduleResponse,
  CreateRegistryRequest,
  ProjectDependenciesResponse,
  ProjectResponse,
  RegistriesResponse,
  RegistryResponse,
  RegistryTestResponse,
  UpdateRegistryRequest,
  PublicAuthProvider,
  PublicLdapProvider,
  PublicScmProbeRequest,
  PublicScmProbeResponse,
  PublicScmSettingsResponse,
  QualityGateSeverity,
  RbacRole,
  ScanJobResponse,
  ScanScheduleResponse,
  SecurityGateResponse,
  ScannedGitReferencesPage,
  SetDefaultSecurityGateRequest,
  SetDefaultSecurityGateResponse,
  Team,
  TeamDetailResponse,
  TriageAlertRequest,
  UpdateGitHubInstallationRequest,
  UpdateGitHubProjectLinkRequest,
  UpdateGitLabConnectionRequest,
  UpdateLdapProviderRequest,
  UpdateOrganizationRequest,
  UpdatePublicScmSettingsRequest,
  UpdateOutboundWebhookRequest,
  UpdateProjectRequest,
  UpdateSecurityGateRequest,
  UpdateScanScheduleRequest,
  UpdatedOutboundWebhookResponse,
  UserSummary,
  WebhookDeliveryListResponse,
  WebhookDeliveryResponse,
  WebhookDeliveryStatus,
} from "../types/domain";

/**
 * In-memory session-bound CSRF token obtained exclusively from `/api/v1/auth/me` or
 * `/api/v1/auth/login`. Never persisted to `localStorage` or `sessionStorage`.
 */
let csrfTokenInMemory: string | null = null;

export function setCsrfToken(token: string | null): void {
  csrfTokenInMemory = token;
}

export function getCsrfToken(): string | null {
  return csrfTokenInMemory;
}

export class ApiClientError extends Error {
  readonly status: number;
  readonly code: string;
  readonly retryAfterSecs: number | null;

  constructor(
    status: number,
    code: string,
    message: string,
    retryAfterSecs: number | null = null,
  ) {
    super(message);
    this.name = "ApiClientError";
    this.status = status;
    this.code = code;
    this.retryAfterSecs = retryAfterSecs;
  }
}

const MUTATING_METHODS = new Set(["POST", "PUT", "PATCH", "DELETE"]);

function parseRetryAfterHeader(value: string | null): number | null {
  if (!value) return null;
  const seconds = Number(value.trim());
  if (Number.isFinite(seconds)) return Math.max(0, Math.ceil(seconds));
  const retryAt = Date.parse(value);
  return Number.isNaN(retryAt)
    ? null
    : Math.max(0, Math.ceil((retryAt - Date.now()) / 1000));
}

interface RequestOptions {
  method?: string;
  body?: unknown;
  skipCsrf?: boolean;
  responseType?: "json" | "void" | "blob";
}

async function apiRequest<T>(path: string, options: RequestOptions = {}): Promise<T> {
  const method = (options.method ?? "GET").toUpperCase();
  const headers: Record<string, string> = {
    Accept: "application/json",
  };

  if (options.body !== undefined) {
    headers["Content-Type"] = "application/json";
  }

  if (MUTATING_METHODS.has(method) && !options.skipCsrf && csrfTokenInMemory) {
    headers["X-CSRF-Token"] = csrfTokenInMemory;
  }

  const response = await fetch(path, {
    method,
    credentials: "include",
    headers,
    body: options.body !== undefined ? JSON.stringify(options.body) : undefined,
  });

  if (!response.ok) {
    let code = `http_${response.status}`;
    let message = response.statusText || "Request failed";
    let retryAfterSecs = parseRetryAfterHeader(response.headers.get("Retry-After"));
    try {
      const errBody = (await response.json()) as Partial<ApiErrorBody>;
      if (typeof errBody.error === "string") code = errBody.error;
      if (typeof errBody.message === "string") message = errBody.message;
      if (
        typeof errBody.retry_after_secs === "number" &&
        Number.isFinite(errBody.retry_after_secs) &&
        errBody.retry_after_secs >= 0
      ) {
        retryAfterSecs = Math.ceil(errBody.retry_after_secs);
      }
    } catch {
      // Ignore non-JSON error payloads.
    }
    throw new ApiClientError(response.status, code, message, retryAfterSecs);
  }

  if (options.responseType === "void" || response.status === 204) {
    return undefined as T;
  }

  if (options.responseType === "blob") {
    return (await response.blob()) as T;
  }

  return (await response.json()) as T;
}

function buildQuery(params: Record<string, string | number | undefined | null>): string {
  const qs = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) {
    if (v !== undefined && v !== null && String(v).trim() !== "") {
      qs.set(k, String(v));
    }
  }
  const encoded = qs.toString();
  return encoded ? `?${encoded}` : "";
}

export interface AlertQueryParams {
  project?: string | null;
  branch?: string | null;
  ref?: string | null;
  pr_number?: number | null;
  pillar?: AlertPillar | null;
  severity?: QualityGateSeverity | null;
  bucket?: AlertBucketFilter;
  q?: string | null;
  limit?: number;
  offset?: number;
}

export interface AuditLogQueryParams {
  action?: string | null;
  target_type?: string | null;
  limit?: number;
  offset?: number;
}

export const api = {
  // Authentication & Session
  getAuthModes(): Promise<AuthModeStatus> {
    return apiRequest<AuthModeStatus>("/api/v1/auth/modes");
  },

  async login(payload: LoginRequest): Promise<AuthMeResponse> {
    const me = await apiRequest<AuthMeResponse>("/api/v1/auth/login", {
      method: "POST",
      body: payload,
      skipCsrf: true,
    });
    setCsrfToken(me.csrf_token);
    return me;
  },

  async logout(): Promise<void> {
    await apiRequest<void>("/api/v1/auth/logout", {
      method: "POST",
      responseType: "void",
    });
    setCsrfToken(null);
  },

  async getMe(): Promise<AuthMeResponse> {
    const me = await apiRequest<AuthMeResponse>("/api/v1/auth/me");
    setCsrfToken(me.csrf_token);
    return me;
  },

  listPublicAuthProviders(): Promise<PublicAuthProvider[]> {
    return apiRequest<PublicAuthProvider[]>("/api/v1/auth/providers");
  },

  // LDAP / Active Directory Authentication & Admin Configuration
  listPublicLdapProviders(): Promise<PublicLdapProvider[]> {
    return apiRequest<PublicLdapProvider[]>("/api/v1/auth/ldap/providers");
  },

  async loginLdap(slug: string, payload: LdapLoginRequest): Promise<AuthMeResponse> {
    const me = await apiRequest<AuthMeResponse>(
      `/api/v1/auth/ldap/${encodeURIComponent(slug)}/login`,
      {
        method: "POST",
        body: payload,
        skipCsrf: true,
      },
    );
    setCsrfToken(me.csrf_token);
    return me;
  },

  listLdapProviders(org: string): Promise<LdapProviderResponse[]> {
    return apiRequest<LdapProviderResponse[]>(
      `/api/v1/organizations/${encodeURIComponent(org)}/auth/ldap`,
    );
  },

  createLdapProvider(
    org: string,
    payload: CreateLdapProviderRequest,
  ): Promise<LdapProviderResponse> {
    return apiRequest<LdapProviderResponse>(
      `/api/v1/organizations/${encodeURIComponent(org)}/auth/ldap`,
      { method: "POST", body: payload },
    );
  },

  updateLdapProvider(
    org: string,
    id: string,
    payload: UpdateLdapProviderRequest,
  ): Promise<LdapProviderResponse> {
    return apiRequest<LdapProviderResponse>(
      `/api/v1/organizations/${encodeURIComponent(org)}/auth/ldap/${encodeURIComponent(id)}`,
      { method: "PUT", body: payload },
    );
  },

  deleteLdapProvider(org: string, id: string): Promise<void> {
    return apiRequest<void>(
      `/api/v1/organizations/${encodeURIComponent(org)}/auth/ldap/${encodeURIComponent(id)}`,
      { method: "DELETE", responseType: "void" },
    );
  },

  testLdapProvider(org: string, id: string): Promise<LdapTestConnectionResponse> {
    return apiRequest<LdapTestConnectionResponse>(
      `/api/v1/organizations/${encodeURIComponent(org)}/auth/ldap/${encodeURIComponent(id)}/test`,
      { method: "POST" },
    );
  },

  // Organizations & Members
  listOrganizations(): Promise<Organization[]> {
    return apiRequest<Organization[]>("/api/v1/organizations");
  },

  createOrganization(payload: CreateOrganizationRequest): Promise<Organization> {
    return apiRequest<Organization>("/api/v1/organizations", {
      method: "POST",
      body: payload,
    });
  },

  updateOrganization(org: string, payload: UpdateOrganizationRequest): Promise<Organization> {
    return apiRequest<Organization>(`/api/v1/organizations/${encodeURIComponent(org)}`, {
      method: "PATCH",
      body: payload,
    });
  },

  listSecurityGates(org: string): Promise<SecurityGateResponse[]> {
    return apiRequest<SecurityGateResponse[]>(
      `/api/v1/organizations/${encodeURIComponent(org)}/security-gates`,
    );
  },

  createSecurityGate(org: string, payload: CreateSecurityGateRequest): Promise<SecurityGateResponse> {
    return apiRequest<SecurityGateResponse>(
      `/api/v1/organizations/${encodeURIComponent(org)}/security-gates`,
      { method: "POST", body: payload },
    );
  },

  updateSecurityGate(
    org: string,
    gateId: string,
    payload: UpdateSecurityGateRequest,
  ): Promise<SecurityGateResponse> {
    return apiRequest<SecurityGateResponse>(
      `/api/v1/organizations/${encodeURIComponent(org)}/security-gates/${encodeURIComponent(gateId)}`,
      { method: "PUT", body: payload },
    );
  },

  deleteSecurityGate(org: string, gateId: string): Promise<void> {
    return apiRequest<void>(
      `/api/v1/organizations/${encodeURIComponent(org)}/security-gates/${encodeURIComponent(gateId)}`,
      { method: "DELETE", responseType: "void" },
    );
  },

  setDefaultSecurityGate(org: string, gateId: string): Promise<SetDefaultSecurityGateResponse> {
    const payload: SetDefaultSecurityGateRequest = { gate_id: gateId };
    return apiRequest<SetDefaultSecurityGateResponse>(
      `/api/v1/organizations/${encodeURIComponent(org)}/security-gates/default`,
      { method: "PUT", body: payload },
    );
  },

  listOrgMembers(org: string): Promise<OrganizationMemberResponse[]> {
    return apiRequest<OrganizationMemberResponse[]>(
      `/api/v1/organizations/${encodeURIComponent(org)}/members`,
    );
  },

  createLocalUser(org: string, payload: CreateLocalUserRequest): Promise<UserSummary> {
    return apiRequest<UserSummary>(`/api/v1/organizations/${encodeURIComponent(org)}/users`, {
      method: "POST",
      body: payload,
    });
  },

  upsertOrgMember(org: string, userId: string, role: RbacRole): Promise<void> {
    return apiRequest<void>(
      `/api/v1/organizations/${encodeURIComponent(org)}/members/${encodeURIComponent(userId)}`,
      { method: "PUT", body: { role }, responseType: "void" },
    );
  },

  removeOrgMember(org: string, userId: string): Promise<void> {
    return apiRequest<void>(
      `/api/v1/organizations/${encodeURIComponent(org)}/members/${encodeURIComponent(userId)}`,
      { method: "DELETE", responseType: "void" },
    );
  },

  // Teams & N:N Team-Project roles
  listTeams(org: string): Promise<Team[]> {
    return apiRequest<Team[]>(`/api/v1/organizations/${encodeURIComponent(org)}/teams`);
  },

  getTeam(org: string, team: string): Promise<TeamDetailResponse> {
    return apiRequest<TeamDetailResponse>(
      `/api/v1/organizations/${encodeURIComponent(org)}/teams/${encodeURIComponent(team)}`,
    );
  },

  createTeam(org: string, payload: CreateTeamRequest): Promise<Team> {
    return apiRequest<Team>(`/api/v1/organizations/${encodeURIComponent(org)}/teams`, {
      method: "POST",
      body: payload,
    });
  },

  updateTeam(org: string, team: string, name: string): Promise<Team> {
    return apiRequest<Team>(
      `/api/v1/organizations/${encodeURIComponent(org)}/teams/${encodeURIComponent(team)}`,
      { method: "PATCH", body: { name } },
    );
  },

  deleteTeam(org: string, team: string): Promise<void> {
    return apiRequest<void>(
      `/api/v1/organizations/${encodeURIComponent(org)}/teams/${encodeURIComponent(team)}`,
      { method: "DELETE", responseType: "void" },
    );
  },

  addTeamMember(org: string, team: string, userId: string): Promise<void> {
    return apiRequest<void>(
      `/api/v1/organizations/${encodeURIComponent(org)}/teams/${encodeURIComponent(team)}/members/${encodeURIComponent(userId)}`,
      { method: "PUT", responseType: "void" },
    );
  },

  removeTeamMember(org: string, team: string, userId: string): Promise<void> {
    return apiRequest<void>(
      `/api/v1/organizations/${encodeURIComponent(org)}/teams/${encodeURIComponent(team)}/members/${encodeURIComponent(userId)}`,
      { method: "DELETE", responseType: "void" },
    );
  },

  upsertTeamProjectRole(
    org: string,
    team: string,
    project: string,
    role: RbacRole,
  ): Promise<void> {
    return apiRequest<void>(
      `/api/v1/organizations/${encodeURIComponent(org)}/teams/${encodeURIComponent(team)}/projects/${encodeURIComponent(project)}`,
      { method: "PUT", body: { role }, responseType: "void" },
    );
  },

  removeTeamProjectRole(org: string, team: string, project: string): Promise<void> {
    return apiRequest<void>(
      `/api/v1/organizations/${encodeURIComponent(org)}/teams/${encodeURIComponent(team)}/projects/${encodeURIComponent(project)}`,
      { method: "DELETE", responseType: "void" },
    );
  },

  // Projects
  listProjects(org: string): Promise<ProjectResponse[]> {
    return apiRequest<ProjectResponse[]>(
      `/api/v1/organizations/${encodeURIComponent(org)}/projects`,
    );
  },

  listScannedGitRefs(org: string, project: string, offset: number): Promise<ScannedGitReferencesPage> {
    const query = buildQuery({ offset });
    return apiRequest<ScannedGitReferencesPage>(
      `/api/v1/organizations/${encodeURIComponent(org)}/projects/${encodeURIComponent(project)}/refs${query}`,
    );
  },

  listGitReferenceInventory(
    org: string,
    project: string,
  ): Promise<GitReferenceInventoryResponse> {
    return apiRequest<GitReferenceInventoryResponse>(
      `/api/v1/organizations/${encodeURIComponent(org)}/projects/${encodeURIComponent(project)}/refs/inventory`,
    );
  },

  createProject(org: string, payload: CreateProjectRequest): Promise<ProjectResponse> {
    return apiRequest<ProjectResponse>(
      `/api/v1/organizations/${encodeURIComponent(org)}/projects`,
      { method: "POST", body: payload },
    );
  },

  updateProject(
    org: string,
    project: string,
    payload: UpdateProjectRequest,
  ): Promise<ProjectResponse> {
    return apiRequest<ProjectResponse>(
      `/api/v1/organizations/${encodeURIComponent(org)}/projects/${encodeURIComponent(project)}`,
      { method: "PATCH", body: payload },
    );
  },

  deleteProject(org: string, project: string): Promise<void> {
    return apiRequest<void>(
      `/api/v1/organizations/${encodeURIComponent(org)}/projects/${encodeURIComponent(project)}`,
      { method: "DELETE", responseType: "void" },
    );
  },

  bulkDeleteProjects(org: string, projectIds: string[]): Promise<BulkDeleteProjectsResponse> {
    const payload: BulkDeleteProjectsRequest = { project_ids: projectIds };
    return apiRequest<BulkDeleteProjectsResponse>(
      `/api/v1/organizations/${encodeURIComponent(org)}/projects/bulk-delete`,
      { method: "POST", body: payload },
    );
  },

  // Public GitHub.com and GitLab.com repositories
  getPublicScmSettings(org: string): Promise<PublicScmSettingsResponse> {
    return apiRequest<PublicScmSettingsResponse>(
      `/api/v1/organizations/${encodeURIComponent(org)}/integrations/public-scm`,
    );
  },

  updatePublicScmSettings(
    org: string,
    payload: UpdatePublicScmSettingsRequest,
  ): Promise<PublicScmSettingsResponse> {
    return apiRequest<PublicScmSettingsResponse>(
      `/api/v1/organizations/${encodeURIComponent(org)}/integrations/public-scm`,
      { method: "PATCH", body: payload },
    );
  },

  probePublicRepository(
    org: string,
    payload: PublicScmProbeRequest,
  ): Promise<PublicScmProbeResponse> {
    return apiRequest<PublicScmProbeResponse>(
      `/api/v1/organizations/${encodeURIComponent(org)}/integrations/public-scm/probe`,
      { method: "POST", body: payload },
    );
  },

  importPublicRepository(
    org: string,
    payload: ImportPublicRepositoryRequest,
  ): Promise<ImportPublicRepositoryResponse> {
    return apiRequest<ImportPublicRepositoryResponse>(
      `/api/v1/organizations/${encodeURIComponent(org)}/integrations/public-scm/import`,
      { method: "POST", body: payload },
    );
  },

  // Alerts & Collaborative Triage
  listOrgAlerts(org: string, params: AlertQueryParams = {}): Promise<AlertListResponse> {
    const query = buildQuery({
      project: params.project ?? undefined,
      branch: params.branch ?? undefined,
      ref: params.ref ?? undefined,
      pr_number: params.pr_number ?? undefined,
      pillar: params.pillar ?? undefined,
      severity: params.severity ?? undefined,
      bucket: params.bucket ?? "all",
      q: params.q ?? undefined,
      limit: params.limit ?? 200,
      offset: params.offset ?? 0,
    });
    return apiRequest<AlertListResponse>(
      `/api/v1/organizations/${encodeURIComponent(org)}/alerts${query}`,
    );
  },

  getAlert(alertId: string): Promise<AlertDetailResponse> {
    return apiRequest<AlertDetailResponse>(`/api/v1/alerts/${encodeURIComponent(alertId)}`);
  },

  triageAlert(alertId: string, payload: TriageAlertRequest): Promise<AlertDetailResponse> {
    return apiRequest<AlertDetailResponse>(
      `/api/v1/alerts/${encodeURIComponent(alertId)}/triage`,
      { method: "POST", body: payload },
    );
  },

  reopenAlert(alertId: string, reason?: string): Promise<AlertDetailResponse> {
    return apiRequest<AlertDetailResponse>(
      `/api/v1/alerts/${encodeURIComponent(alertId)}/reopen`,
      { method: "POST", body: reason?.trim() ? { reason: reason.trim() } : {} },
    );
  },

  createAlertComment(alertId: string, body: string): Promise<AlertEventResponse> {
    return apiRequest<AlertEventResponse>(
      `/api/v1/alerts/${encodeURIComponent(alertId)}/comments`,
      { method: "POST", body: { body } },
    );
  },

  // Integration health
  listIntegrationHealth(org: string): Promise<IntegrationHealthResponse[]> {
    return apiRequest<IntegrationHealthResponse[]>(
      `/api/v1/organizations/${encodeURIComponent(org)}/integrations/health`,
    );
  },

  // API Tokens
  listApiTokens(org: string, revoked?: boolean): Promise<ApiTokenSummary[]> {
    const query = revoked === undefined ? "" : `?revoked=${revoked}`;
    return apiRequest<ApiTokenSummary[]>(
      `/api/v1/organizations/${encodeURIComponent(org)}/tokens${query}`,
    );
  },

  createApiToken(
    org: string,
    payload: CreateApiTokenRequest,
  ): Promise<CreatedApiTokenResponse> {
    return apiRequest<CreatedApiTokenResponse>(
      `/api/v1/organizations/${encodeURIComponent(org)}/tokens`,
      { method: "POST", body: payload },
    );
  },

  revokeApiToken(org: string, tokenId: string): Promise<void> {
    return apiRequest<void>(
      `/api/v1/organizations/${encodeURIComponent(org)}/tokens/${encodeURIComponent(tokenId)}`,
      { method: "DELETE", responseType: "void" },
    );
  },

  // Audit Logs
  listAuditLogs(org: string, params: AuditLogQueryParams = {}): Promise<AuditLogPageResponse> {
    const query = buildQuery({
      action: params.action ?? undefined,
      target_type: params.target_type ?? undefined,
      limit: params.limit ?? 50,
      offset: params.offset ?? 0,
    });
    return apiRequest<AuditLogPageResponse>(
      `/api/v1/organizations/${encodeURIComponent(org)}/audit-logs${query}`,
    );
  },

  exportAuditLogs(org: string, params: AuditLogQueryParams = {}): Promise<AuditLogEntry[]> {
    const query = buildQuery({
      action: params.action ?? undefined,
      target_type: params.target_type ?? undefined,
    });
    return apiRequest<AuditLogEntry[]>(
      `/api/v1/organizations/${encodeURIComponent(org)}/audit-logs/export${query}`,
    );
  },

  // Outbound Standard Webhooks & Dead-Letter Queue
  listWebhooks(org: string, project?: string | null): Promise<OutboundWebhookResponse[]> {
    const query = buildQuery({ project: project ?? undefined });
    return apiRequest<OutboundWebhookResponse[]>(
      `/api/v1/organizations/${encodeURIComponent(org)}/webhooks${query}`,
    );
  },

  createWebhook(
    org: string,
    payload: CreateOutboundWebhookRequest,
  ): Promise<CreatedOutboundWebhookResponse> {
    return apiRequest<CreatedOutboundWebhookResponse>(
      `/api/v1/organizations/${encodeURIComponent(org)}/webhooks`,
      { method: "POST", body: payload },
    );
  },

  updateWebhook(
    org: string,
    webhookId: string,
    payload: UpdateOutboundWebhookRequest,
  ): Promise<UpdatedOutboundWebhookResponse> {
    return apiRequest<UpdatedOutboundWebhookResponse>(
      `/api/v1/organizations/${encodeURIComponent(org)}/webhooks/${encodeURIComponent(webhookId)}`,
      { method: "PUT", body: payload },
    );
  },

  deleteWebhook(org: string, webhookId: string): Promise<void> {
    return apiRequest<void>(
      `/api/v1/organizations/${encodeURIComponent(org)}/webhooks/${encodeURIComponent(webhookId)}`,
      { method: "DELETE", responseType: "void" },
    );
  },

  testWebhook(org: string, webhookId: string): Promise<WebhookDeliveryResponse> {
    return apiRequest<WebhookDeliveryResponse>(
      `/api/v1/organizations/${encodeURIComponent(org)}/webhooks/${encodeURIComponent(webhookId)}/test`,
      { method: "POST" },
    );
  },

  listWebhookDeliveries(
    org: string,
    webhookId: string,
    params: { status?: WebhookDeliveryStatus | null; limit?: number; offset?: number } = {},
  ): Promise<WebhookDeliveryListResponse> {
    const query = buildQuery({
      status: params.status ?? undefined,
      limit: params.limit ?? 50,
      offset: params.offset ?? 0,
    });
    return apiRequest<WebhookDeliveryListResponse>(
      `/api/v1/organizations/${encodeURIComponent(org)}/webhooks/${encodeURIComponent(webhookId)}/deliveries${query}`,
    );
  },

  replayWebhookDelivery(
    org: string,
    webhookId: string,
    deliveryId: string,
  ): Promise<WebhookDeliveryResponse> {
    return apiRequest<WebhookDeliveryResponse>(
      `/api/v1/organizations/${encodeURIComponent(org)}/webhooks/${encodeURIComponent(webhookId)}/deliveries/${encodeURIComponent(deliveryId)}/replay`,
      { method: "POST" },
    );
  },

  // GitHub & GHES Integration
  listGitHubInstallations(org: string): Promise<GitHubInstallationResponse[]> {
    return apiRequest<GitHubInstallationResponse[]>(
      `/api/v1/organizations/${encodeURIComponent(org)}/integrations/github`,
    );
  },

  createGitHubInstallation(
    org: string,
    payload: CreateGitHubInstallationRequest,
  ): Promise<GitHubInstallationResponse> {
    return apiRequest<GitHubInstallationResponse>(
      `/api/v1/organizations/${encodeURIComponent(org)}/integrations/github`,
      { method: "POST", body: payload },
    );
  },

  updateGitHubInstallation(
    org: string,
    installationId: string,
    payload: UpdateGitHubInstallationRequest,
  ): Promise<GitHubInstallationResponse> {
    return apiRequest<GitHubInstallationResponse>(
      `/api/v1/organizations/${encodeURIComponent(org)}/integrations/github/${encodeURIComponent(installationId)}`,
      { method: "PUT", body: payload },
    );
  },

  deleteGitHubInstallation(org: string, installationId: string): Promise<void> {
    return apiRequest<void>(
      `/api/v1/organizations/${encodeURIComponent(org)}/integrations/github/${encodeURIComponent(installationId)}`,
      { method: "DELETE", responseType: "void" },
    );
  },

  testGitHubInstallation(org: string, installationId: string): Promise<ConnectionTestResponse> {
    return apiRequest<ConnectionTestResponse>(
      `/api/v1/organizations/${encodeURIComponent(org)}/integrations/github/${encodeURIComponent(installationId)}/test`,
      { method: "POST" },
    );
  },

  listGitHubInstallationRepositories(
    org: string,
    installationId: string,
  ): Promise<GitHubImportableRepoResponse[]> {
    return apiRequest<GitHubImportableRepoResponse[]>(
      `/api/v1/organizations/${encodeURIComponent(org)}/integrations/github/${encodeURIComponent(installationId)}/repositories`,
    );
  },

  importGitHubRepositories(
    org: string,
    installationId: string,
    payload: ImportGitHubRepositoriesRequest,
  ): Promise<ImportGitHubRepositoriesResponse> {
    return apiRequest<ImportGitHubRepositoriesResponse>(
      `/api/v1/organizations/${encodeURIComponent(org)}/integrations/github/${encodeURIComponent(installationId)}/import`,
      { method: "POST", body: payload },
    );
  },

  listGitHubInstallationLinks(
    org: string,
    installationId: string,
  ): Promise<GitHubProjectLinkResponse[]> {
    return apiRequest<GitHubProjectLinkResponse[]>(
      `/api/v1/organizations/${encodeURIComponent(org)}/integrations/github/${encodeURIComponent(installationId)}/links`,
    );
  },

  updateGitHubProjectLink(
    org: string,
    project: string,
    payload: UpdateGitHubProjectLinkRequest,
  ): Promise<GitHubProjectLinkResponse> {
    return apiRequest<GitHubProjectLinkResponse>(
      `/api/v1/organizations/${encodeURIComponent(org)}/projects/${encodeURIComponent(project)}/integrations/github`,
      { method: "PUT", body: payload },
    );
  },

  // GitLab & Self-Managed Integration
  listGitLabConnections(org: string): Promise<GitLabConnectionResponse[]> {
    return apiRequest<GitLabConnectionResponse[]>(
      `/api/v1/organizations/${encodeURIComponent(org)}/integrations/gitlab`,
    );
  },

  createGitLabConnection(
    org: string,
    payload: CreateGitLabConnectionRequest,
  ): Promise<GitLabConnectionResponse> {
    return apiRequest<GitLabConnectionResponse>(
      `/api/v1/organizations/${encodeURIComponent(org)}/integrations/gitlab`,
      { method: "POST", body: payload },
    );
  },

  updateGitLabConnection(
    org: string,
    connectionId: string,
    payload: UpdateGitLabConnectionRequest,
  ): Promise<GitLabConnectionResponse> {
    return apiRequest<GitLabConnectionResponse>(
      `/api/v1/organizations/${encodeURIComponent(org)}/integrations/gitlab/${encodeURIComponent(connectionId)}`,
      { method: "PUT", body: payload },
    );
  },

  deleteGitLabConnection(org: string, connectionId: string): Promise<void> {
    return apiRequest<void>(
      `/api/v1/organizations/${encodeURIComponent(org)}/integrations/gitlab/${encodeURIComponent(connectionId)}`,
      { method: "DELETE", responseType: "void" },
    );
  },

  testGitLabConnection(org: string, connectionId: string): Promise<ConnectionTestResponse> {
    return apiRequest<ConnectionTestResponse>(
      `/api/v1/organizations/${encodeURIComponent(org)}/integrations/gitlab/${encodeURIComponent(connectionId)}/test`,
      { method: "POST" },
    );
  },

  browseGitLabProjects(
    org: string,
    connectionId: string,
    params: { search?: string; page?: number; per_page?: number } = {},
  ): Promise<GitLabBrowseProject[]> {
    const query = buildQuery({
      search: params.search ?? undefined,
      page: params.page ?? 1,
      per_page: params.per_page ?? 50,
    });
    return apiRequest<GitLabBrowseProject[]>(
      `/api/v1/organizations/${encodeURIComponent(org)}/integrations/gitlab/${encodeURIComponent(connectionId)}/projects${query}`,
    );
  },

  listGitLabConnectionLinks(
    org: string,
    connectionId: string,
  ): Promise<GitLabProjectLinkResponse[]> {
    return apiRequest<GitLabProjectLinkResponse[]>(
      `/api/v1/organizations/${encodeURIComponent(org)}/integrations/gitlab/${encodeURIComponent(connectionId)}/links`,
    );
  },

  importGitLabProjects(
    org: string,
    connectionId: string,
    payload: ImportGitLabProjectsRequest,
  ): Promise<ImportGitLabProjectsResponse> {
    return apiRequest<ImportGitLabProjectsResponse>(
      `/api/v1/organizations/${encodeURIComponent(org)}/integrations/gitlab/${encodeURIComponent(connectionId)}/import`,
      { method: "POST", body: payload },
    );
  },

  // Server-side ScanJobs (ADR 0008)
  listScanJobs(
    org: string,
    project: string,
    params: { limit?: number; offset?: number } = {},
  ): Promise<ScanJobResponse[]> {
    const query = buildQuery({
      limit: params.limit ?? 50,
      offset: params.offset ?? 0,
    });
    return apiRequest<ScanJobResponse[]>(
      `/api/v1/organizations/${encodeURIComponent(org)}/projects/${encodeURIComponent(project)}/scan-jobs${query}`,
    );
  },

  listOrganizationActiveScanJobs(
    org: string,
    params: { limit?: number; offset?: number } = {},
  ): Promise<OrganizationActiveScanJobsResponse> {
    const query = buildQuery({
      limit: params.limit ?? 100,
      offset: params.offset ?? 0,
    });
    return apiRequest<OrganizationActiveScanJobsResponse>(
      `/api/v1/organizations/${encodeURIComponent(org)}/scan-jobs${query}`,
    );
  },

  getScanJob(org: string, project: string, jobId: string): Promise<ScanJobResponse> {
    return apiRequest<ScanJobResponse>(
      `/api/v1/organizations/${encodeURIComponent(org)}/projects/${encodeURIComponent(project)}/scan-jobs/${encodeURIComponent(jobId)}`,
    );
  },

  createScanJob(
    org: string,
    project: string,
    payload: CreateScanJobRequest = {},
  ): Promise<ScanJobResponse> {
    return apiRequest<ScanJobResponse>(
      `/api/v1/organizations/${encodeURIComponent(org)}/projects/${encodeURIComponent(project)}/scan-jobs`,
      { method: "POST", body: payload },
    );
  },

  cancelScanJob(org: string, project: string, jobId: string): Promise<ScanJobResponse> {
    return apiRequest<ScanJobResponse>(
      `/api/v1/organizations/${encodeURIComponent(org)}/projects/${encodeURIComponent(project)}/scan-jobs/${encodeURIComponent(jobId)}/cancel`,
      { method: "POST" },
    );
  },

  // Dependency graphs (#75) and private registries (#105)
  getProjectDependencies(
    org: string,
    project: string,
    gitRef: string | null,
  ): Promise<ProjectDependenciesResponse> {
    const query = buildQuery({ ref: gitRef });
    return apiRequest<ProjectDependenciesResponse>(
      `/api/v1/organizations/${encodeURIComponent(org)}/projects/${encodeURIComponent(project)}/dependencies${query}`,
    );
  },

  listRegistries(org: string): Promise<RegistriesResponse> {
    return apiRequest<RegistriesResponse>(
      `/api/v1/organizations/${encodeURIComponent(org)}/registries`,
    );
  },

  createRegistry(org: string, payload: CreateRegistryRequest): Promise<RegistryResponse> {
    return apiRequest<RegistryResponse>(
      `/api/v1/organizations/${encodeURIComponent(org)}/registries`,
      { method: "POST", body: payload },
    );
  },

  updateRegistry(
    org: string,
    registryId: string,
    payload: UpdateRegistryRequest,
  ): Promise<RegistryResponse> {
    return apiRequest<RegistryResponse>(
      `/api/v1/organizations/${encodeURIComponent(org)}/registries/${encodeURIComponent(registryId)}`,
      { method: "PUT", body: payload },
    );
  },

  deleteRegistry(org: string, registryId: string): Promise<void> {
    return apiRequest<void>(
      `/api/v1/organizations/${encodeURIComponent(org)}/registries/${encodeURIComponent(registryId)}`,
      { method: "DELETE", responseType: "void" },
    );
  },

  testRegistry(org: string, registryId: string): Promise<RegistryTestResponse> {
    return apiRequest<RegistryTestResponse>(
      `/api/v1/organizations/${encodeURIComponent(org)}/registries/${encodeURIComponent(registryId)}/test`,
      { method: "POST" },
    );
  },

  // Cron ScanSchedules (ADR 0008 / #71)
  listScanSchedules(org: string, project: string): Promise<ScanScheduleResponse[]> {
    return apiRequest<ScanScheduleResponse[]>(
      `/api/v1/organizations/${encodeURIComponent(org)}/projects/${encodeURIComponent(project)}/scan-schedules`,
    );
  },

  createScanSchedule(
    org: string,
    project: string,
    payload: CreateScanScheduleRequest,
  ): Promise<ScanScheduleResponse> {
    return apiRequest<ScanScheduleResponse>(
      `/api/v1/organizations/${encodeURIComponent(org)}/projects/${encodeURIComponent(project)}/scan-schedules`,
      { method: "POST", body: payload },
    );
  },

  updateScanSchedule(
    org: string,
    project: string,
    scheduleId: string,
    payload: UpdateScanScheduleRequest,
  ): Promise<ScanScheduleResponse> {
    return apiRequest<ScanScheduleResponse>(
      `/api/v1/organizations/${encodeURIComponent(org)}/projects/${encodeURIComponent(project)}/scan-schedules/${encodeURIComponent(scheduleId)}`,
      { method: "PUT", body: payload },
    );
  },

  deleteScanSchedule(org: string, project: string, scheduleId: string): Promise<void> {
    return apiRequest<void>(
      `/api/v1/organizations/${encodeURIComponent(org)}/projects/${encodeURIComponent(project)}/scan-schedules/${encodeURIComponent(scheduleId)}`,
      { method: "DELETE", responseType: "void" },
    );
  },

  listOrganizationScanSchedules(org: string): Promise<OrganizationScanScheduleResponse[]> {
    return apiRequest<OrganizationScanScheduleResponse[]>(
      `/api/v1/organizations/${encodeURIComponent(org)}/scan-schedules`,
    );
  },

  createOrganizationScanSchedule(
    org: string,
    payload: OrganizationScanScheduleRequest,
  ): Promise<OrganizationScanScheduleResponse> {
    return apiRequest<OrganizationScanScheduleResponse>(
      `/api/v1/organizations/${encodeURIComponent(org)}/scan-schedules`,
      { method: "POST", body: payload },
    );
  },

  updateOrganizationScanSchedule(
    org: string,
    scheduleId: string,
    payload: OrganizationScanScheduleRequest,
  ): Promise<OrganizationScanScheduleResponse> {
    return apiRequest<OrganizationScanScheduleResponse>(
      `/api/v1/organizations/${encodeURIComponent(org)}/scan-schedules/${encodeURIComponent(scheduleId)}`,
      { method: "PUT", body: payload },
    );
  },

  deleteOrganizationScanSchedule(org: string, scheduleId: string): Promise<void> {
    return apiRequest<void>(
      `/api/v1/organizations/${encodeURIComponent(org)}/scan-schedules/${encodeURIComponent(scheduleId)}`,
      { method: "DELETE", responseType: "void" },
    );
  },

  previewScanSchedule(
    org: string,
    payload: PreviewScanScheduleRequest,
  ): Promise<PreviewScanScheduleResponse> {
    return apiRequest<PreviewScanScheduleResponse>(
      `/api/v1/organizations/${encodeURIComponent(org)}/scan-schedules/preview`,
      { method: "POST", body: payload },
    );
  },
};
