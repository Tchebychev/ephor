import { expect, test } from "@playwright/test";

import { startE2eServer, type E2eServerContext } from "./helpers/server-harness";

let server: E2eServerContext;

test.beforeAll(async () => {
  server = await startE2eServer();
});

test.afterAll(async () => {
  await server?.stop();
});

test("split-view project and repository links navigate to Ephor and the linked SCM", async ({
  page,
}) => {
  const githubInstallationId = "22222222-2222-4222-8222-222222222222";
  const githubEnterpriseInstallationId = "77777777-7777-4777-8777-777777777777";
  const gitlabConnectionId = "33333333-3333-4333-8333-333333333333";
  const organizationId = "11111111-1111-4111-8111-111111111111";
  const githubApi = `${server.baseUrl}/api/v1/organizations/${server.orgSlug}/integrations/github`;
  const gitlabApi = `${server.baseUrl}/api/v1/organizations/${server.orgSlug}/integrations/gitlab`;
  const publicScmApi = `${server.baseUrl}/api/v1/organizations/${server.orgSlug}/integrations/public-scm`;

  await page.route(githubApi, (route) =>
    route.fulfill({
      json: [
        {
          id: githubInstallationId,
          organization_id: organizationId,
          name: "GitHub Production",
          app_id: 914208,
          installation_id: 54829104,
          api_base_url: "https://api.github.com",
          webhook_url: "/api/v1/webhooks/github/test",
          has_webhook_secret: true,
          has_custom_ca: false,
          has_pinned_jwks: false,
          oidc_issuer_url: "https://token.actions.githubusercontent.com",
          oidc_audience: server.baseUrl,
          auto_provision_enabled: true,
          pr_comment_enabled_default: true,
          server_scan_enabled: true,
          linked_projects_count: 1,
          created_at: "2026-01-01T00:00:00Z",
          updated_at: "2026-01-01T00:00:00Z",
        },
        {
          id: githubEnterpriseInstallationId,
          organization_id: organizationId,
          name: "GitHub Enterprise",
          app_id: 914209,
          installation_id: 54829105,
          api_base_url: "https://github.enterprise.test/api/v3",
          webhook_url: "/api/v1/webhooks/github/enterprise",
          has_webhook_secret: true,
          has_custom_ca: false,
          has_pinned_jwks: false,
          oidc_issuer_url: "https://token.actions.githubusercontent.com",
          oidc_audience: server.baseUrl,
          auto_provision_enabled: false,
          pr_comment_enabled_default: false,
          server_scan_enabled: true,
          linked_projects_count: 1,
          created_at: "2026-01-01T00:00:00Z",
          updated_at: "2026-01-01T00:00:00Z",
        },
      ],
    }),
  );
  await page.route(`${githubApi}/${githubInstallationId}/links`, (route) =>
    route.fulfill({
      json: [
        {
          project_id: "44444444-4444-4444-8444-444444444444",
          project_name: "Payments API",
          project_slug: "payments-api",
          default_branch: "main",
          repo_full_name: "acme/payments-api",
          repository_id: 78234190,
          repository_owner_id: 78234000,
          installation_id: githubInstallationId,
          allowed_refs: [],
          allowed_workflow_refs: [],
          effective_pr_comment_enabled: true,
          pr_comment_enabled: null,
          created_at: "2026-01-01T00:00:00Z",
        },
      ],
    }),
  );
  await page.route(`${githubApi}/${githubEnterpriseInstallationId}/links`, (route) =>
    route.fulfill({
      json: [
        {
          project_id: "66666666-6666-4666-8666-666666666666",
          project_name: "Inventory API",
          project_slug: "inventory-api",
          default_branch: "main",
          repo_full_name: "corp/inventory-api",
          repository_id: 88234190,
          repository_owner_id: 88234000,
          installation_id: githubEnterpriseInstallationId,
          allowed_refs: [],
          allowed_workflow_refs: [],
          effective_pr_comment_enabled: false,
          pr_comment_enabled: null,
          created_at: "2026-01-01T00:00:00Z",
        },
      ],
    }),
  );
  await page.route(gitlabApi, (route) =>
    route.fulfill({
      json: [
        {
          id: gitlabConnectionId,
          organization_id: organizationId,
          display_name: "GitLab Self-Managed",
          base_url: "https://gitlab.example.test",
          auth_kind: "service_account",
          has_webhook_secret: true,
          has_extra_ca_pem: false,
          has_pinned_jwks: false,
          oidc_issuer_url: "https://gitlab.example.test",
          oidc_audience: server.baseUrl,
          auto_provision_enabled: false,
          allowed_namespace_ids: [],
          mr_note_enabled_default: true,
          server_scan_enabled: true,
          webhook_path: "/api/v1/webhooks/gitlab/test",
          linked_projects_count: 1,
          created_at: "2026-01-01T00:00:00Z",
          updated_at: "2026-01-01T00:00:00Z",
        },
      ],
    }),
  );
  await page.route(`${gitlabApi}/${gitlabConnectionId}/links`, (route) =>
    route.fulfill({
      json: [
        {
          project_id: "55555555-5555-4555-8555-555555555555",
          project_name: "Billing API",
          project_slug: "billing-api",
          default_branch: "main",
          gitlab_project_id: 4242,
          path_with_namespace: "platform/billing-api",
          web_url: "https://gitlab.example.test/platform/billing-api",
          mr_note_enabled: null,
          effective_mr_note_enabled: true,
        },
      ],
    }),
  );
  await page.route(/\/integrations\/health$/, (route) =>
    route.fulfill({
      json: [
        {
          integration_id: githubInstallationId,
          provider: "github",
          name: "GitHub Production",
          status: "healthy",
          last_checked_at: "2026-01-01T00:00:00Z",
          last_success_at: "2026-01-01T00:00:00Z",
          consecutive_failures: 0,
        },
        {
          integration_id: githubEnterpriseInstallationId,
          provider: "github",
          name: "GitHub Enterprise",
          status: "degraded",
          last_checked_at: "2026-01-01T00:00:00Z",
          last_success_at: "2026-01-01T00:00:00Z",
          consecutive_failures: 1,
        },
        {
          integration_id: gitlabConnectionId,
          provider: "gitlab",
          name: "GitLab Self-Managed",
          status: "healthy",
          last_checked_at: "2026-01-01T00:00:00Z",
          last_success_at: "2026-01-01T00:00:00Z",
          consecutive_failures: 0,
        },
      ],
    }),
  );
  await page.route(publicScmApi, (route) =>
    route.fulfill({
      json: {
        has_github_token: false,
        has_gitlab_token: false,
        rate_limits: [
          {
            provider: "github",
            channel: "api",
            is_authenticated: false,
            limit: 60,
            remaining: 56,
            reset_at: "2026-01-01T01:00:00Z",
            cooldown_until: null,
            next_request_at: null,
            updated_at: "2026-01-01T00:00:00Z",
          },
          {
            provider: "gitlab",
            channel: "api",
            is_authenticated: false,
            limit: 2000,
            remaining: 1994,
            reset_at: "2026-01-01T01:00:00Z",
            cooldown_until: null,
            next_request_at: null,
            updated_at: "2026-01-01T00:00:00Z",
          },
        ],
      },
    }),
  );
  await page.route(
    `${server.baseUrl}/api/v1/organizations/${server.orgSlug}/projects`,
    (route) =>
      route.fulfill({
        json: [
          {
            id: "99999999-9999-4999-8999-999999999991",
            organization_id: organizationId,
            name: "Payments API",
            slug: "payments-api",
            default_branch: "main",
            is_public_scm: false,
            scm_provider: "github",
            scm_repo_full_name: "acme/payments-api",
            open_alerts_count: 7,
            critical_alerts_count: 1,
            effective_quality_gate_min_severity: "high",
            effective_security_gate_name: "Default",
            server_scan_eligible: true,
            tracked_branches: [],
            created_at: "2026-01-01T00:00:00Z",
            updated_at: "2026-01-01T00:00:00Z",
          },
          {
            id: "99999999-9999-4999-8999-999999999992",
            organization_id: organizationId,
            name: "Billing API",
            slug: "billing-api",
            default_branch: "main",
            is_public_scm: false,
            scm_provider: "gitlab",
            scm_repo_full_name: "platform/billing-api",
            open_alerts_count: 4,
            critical_alerts_count: 0,
            effective_quality_gate_min_severity: "high",
            effective_security_gate_name: "Default",
            server_scan_eligible: true,
            tracked_branches: [],
            created_at: "2026-01-01T00:00:00Z",
            updated_at: "2026-01-01T00:00:00Z",
          },
          {
            id: "88888888-8888-4888-8888-888888888888",
            organization_id: organizationId,
            name: "Public Docs",
            slug: "public-docs",
            default_branch: "main",
            is_public_scm: true,
            scm_provider: "github",
            scm_repo_full_name: "acme/public-docs",
            open_alerts_count: 3,
            critical_alerts_count: 0,
            effective_quality_gate_min_severity: "high",
            effective_security_gate_name: "Default",
            server_scan_eligible: true,
            tracked_branches: [],
            created_at: "2026-01-01T00:00:00Z",
            updated_at: "2026-01-01T00:00:00Z",
          },
        ],
      }),
  );
  await page.goto(`${server.baseUrl}/admin/github`);
  await page.getByTestId("login-email-input").fill(server.adminEmail);
  await page.getByTestId("login-password-input").fill(server.adminPassword);
  await page.getByTestId("login-submit-btn").click();

  await expect(page.getByTestId("scm-integration-workspace-github")).toBeVisible();
  const expectedProjectColumns = [
    "Projet Ephor",
    "Dépôt distant",
    "Branche",
    "Alertes ouvertes",
    "Commentaires PR / notes MR",
  ];
  await expect(page.locator(".scm-workspace__table thead th")).toHaveText(
    expectedProjectColumns,
  );
  await expect(page.getByRole("columnheader", { name: "Alertes ouvertes" })).toBeVisible();
  await expect(
    page.getByTestId("scm-project-internal-payments-api").locator("xpath=ancestor::tr").locator("td").nth(3),
  ).toHaveText("7");
  const githubRail = page.getByRole("complementary", { name: "GitHub sources" });
  await expect(githubRail).not.toContainText("56 / 60 restantes");
  await expect(githubRail).not.toContainText("Réinitialisation");
  await page.getByTestId("scm-workspace-public-github").click();
  await expect(page.locator(".scm-workspace__table thead th")).toHaveText(
    expectedProjectColumns,
  );
  await expect(
    page.getByTestId("scm-project-internal-public-docs").locator("xpath=ancestor::tr").locator("td").nth(3),
  ).toHaveText("3");
  await expect(page.getByRole("columnheader", { name: "Alertes ouvertes" })).toBeVisible();
  await expect(page.getByTestId("public-scm-quota-card-github")).toContainText(
    "56 / 60 restantes",
  );
  await expect(githubRail).not.toContainText("Réinitialisation");
  await page.getByTestId(`gh-inst-select-${githubInstallationId}`).click();
  await page.getByTestId("scm-project-internal-payments-api").click();
  await expect(page).toHaveURL(
    new RegExp(
      `\\?org=${encodeURIComponent(server.orgSlug)}&project=payments-api(?:&|$)`,
    ),
  );

  await page.goto(`${server.baseUrl}/admin/github`);
  await expect(page.getByTestId("scm-integration-workspace-github")).toBeVisible();
  await page.getByTestId(`gh-inst-select-${githubEnterpriseInstallationId}`).click();
  await expect(page.getByTestId("scm-project-remote-inventory-api")).toHaveAttribute(
    "href",
    "https://github.enterprise.test/corp/inventory-api",
  );
  await page.getByTestId(`gh-inst-select-${githubInstallationId}`).click();
  const githubRemote = page.getByTestId("scm-project-remote-payments-api");
  await expect(githubRemote).toHaveAttribute("href", "https://github.com/acme/payments-api");
  await expect(githubRemote).toHaveAttribute("target", "_blank");
  await page.getByTestId("scm-workspace-public-github").click();
  const publicProject = page.getByTestId("scm-project-internal-public-docs");
  await expect(publicProject).toHaveAttribute(
    "href",
    `/?org=${encodeURIComponent(server.orgSlug)}&project=public-docs`,
  );
  await expect(page.getByTestId("scm-project-remote-public-docs")).toHaveAttribute(
    "href",
    "https://github.com/acme/public-docs",
  );

  await page.goto(`${server.baseUrl}/admin/gitlab`);
  await expect(page.getByTestId("scm-integration-workspace-gitlab")).toBeVisible();
  await expect(page.locator(".scm-workspace__table thead th")).toHaveText(
    expectedProjectColumns,
  );
  await expect(
    page.getByTestId("scm-project-internal-billing-api").locator("xpath=ancestor::tr").locator("td").nth(3),
  ).toHaveText("4");
  await expect(page.getByRole("columnheader", { name: "Alertes ouvertes" })).toBeVisible();
  await page.getByTestId(`gitlab-conn-select-${gitlabConnectionId}`).click();
  const gitlabInternal = page.getByTestId("scm-project-internal-billing-api");
  await expect(gitlabInternal).toHaveAttribute(
    "href",
    `/?org=${encodeURIComponent(server.orgSlug)}&project=billing-api`,
  );
  const gitlabRemote = page.getByTestId("scm-project-remote-billing-api");
  await expect(gitlabRemote).toHaveAttribute(
    "href",
    "https://gitlab.example.test/platform/billing-api",
  );
  await expect(gitlabRemote).toHaveAttribute("target", "_blank");
});
