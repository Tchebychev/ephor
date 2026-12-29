import { expect, test, type Page } from "@playwright/test";

import { startE2eServer, type E2eServerContext } from "./helpers/server-harness";

let server: E2eServerContext;

test.beforeAll(async () => {
  server = await startE2eServer();
});

test.afterAll(async () => {
  await server?.stop();
});

async function loginToGitLabAdmin(page: Page) {
  await page.goto(`${server.baseUrl}/admin/gitlab`);
  await page.getByTestId("login-email-input").fill(server.adminEmail);
  await page.getByTestId("login-password-input").fill(server.adminPassword);
  await page.getByTestId("login-submit-btn").click();
  await expect(page.getByTestId("admin-page")).toBeVisible();
}

test("GitLab import opens one modal per connection and bulk-selects all paginated projects", async ({
  page,
}) => {
  const firstConnectionId = "22222222-2222-4222-8222-222222222222";
  const secondConnectionId = "33333333-3333-4333-8333-333333333333";
  const organizationId = "11111111-1111-4111-8111-111111111111";
  const apiBase = `${server.baseUrl}/api/v1/organizations/${server.orgSlug}/integrations/gitlab`;
  const connections = [
    {
      id: firstConnectionId,
      organization_id: organizationId,
      display_name: "GitLab Production",
      base_url: "https://gitlab.example.test",
      auth_kind: "service_account",
      linked_projects_count: 7,
      oidc_issuer_url: "https://gitlab.example.test",
      oidc_audience: "https://ephor.example.test",
      webhook_path: `/api/v1/webhooks/gitlab/${firstConnectionId}`,
      has_webhook_secret: true,
      has_extra_ca_pem: false,
      has_pinned_jwks: false,
      auto_provision_enabled: false,
      server_scan_enabled: true,
      mr_note_enabled_default: true,
      allowed_namespace_ids: [],
      created_at: "2026-01-01T00:00:00Z",
      updated_at: "2026-01-01T00:00:00Z",
    },
    {
      id: secondConnectionId,
      organization_id: organizationId,
      display_name: "GitLab Staging",
      base_url: "https://gitlab-staging.example.test",
      auth_kind: "group_token",
      linked_projects_count: 2,
      oidc_issuer_url: "https://gitlab-staging.example.test",
      oidc_audience: "https://ephor.example.test",
      webhook_path: `/api/v1/webhooks/gitlab/${secondConnectionId}`,
      has_webhook_secret: false,
      has_extra_ca_pem: false,
      has_pinned_jwks: false,
      auto_provision_enabled: false,
      server_scan_enabled: false,
      mr_note_enabled_default: false,
      allowed_namespace_ids: [],
      created_at: "2026-01-01T00:00:00Z",
      updated_at: "2026-01-01T00:00:00Z",
    },
  ];

  const requestedPages: number[] = [];
  let importedProjectIds: number[] = [];

  await page.route(apiBase, (route) => route.fulfill({ json: connections }));
  await page.route(/\/integrations\/gitlab\/[^/]+\/links$/, (route) =>
    route.fulfill({ json: [] }),
  );
  await page.route(
    `${server.baseUrl}/api/v1/organizations/${server.orgSlug}/integrations/health`,
    (route) =>
      route.fulfill({
        json: [
          {
            provider: "gitlab",
            integration_id: firstConnectionId,
            name: "GitLab Production",
            status: "unknown",
            last_checked_at: null,
            last_success_at: null,
            consecutive_failures: 0,
          },
          {
            provider: "gitlab",
            integration_id: secondConnectionId,
            name: "GitLab Staging",
            status: "healthy",
            last_checked_at: new Date().toISOString(),
            last_success_at: new Date().toISOString(),
            consecutive_failures: 0,
          },
        ],
      }),
  );
  await page.route(`${apiBase}/*/projects**`, async (route) => {
    const url = new URL(route.request().url());
    const pageNumber = Number(url.searchParams.get("page") ?? "1");
    const pageSize = Number(url.searchParams.get("per_page") ?? "50");
    requestedPages.push(pageNumber);

    const firstProjectNumber = (pageNumber - 1) * pageSize + 1;
    const lastProjectNumber = Math.min(firstProjectNumber + pageSize - 1, 1000);
    const projects = Array.from(
      { length: Math.max(0, lastProjectNumber - firstProjectNumber + 1) },
      (_, index) => {
        const projectNumber = firstProjectNumber + index;
        const name = `service-${String(projectNumber).padStart(4, "0")}`;
        return {
          gitlab_project_id: 10_000 + projectNumber,
          name,
          path: name,
          path_with_namespace: `platform/${name}`,
          default_branch: "main",
          already_imported: false,
          visibility: "private",
        };
      },
    );
    await route.fulfill({ json: projects });
  });
  await page.route(`${apiBase}/*/import`, async (route) => {
    const payload = route.request().postDataJSON() as {
      projects: Array<{ gitlab_project_id: number }>;
      trigger_initial_scan: boolean;
    };
    importedProjectIds = payload.projects.map((project) => project.gitlab_project_id);
    await route.fulfill({
      status: 201,
      json: {
        imported: payload.projects.map(() => ({})),
        scan_job_ids: [],
      },
    });
  });

  await loginToGitLabAdmin(page);

  const firstSelector = page.getByTestId(`gitlab-conn-select-${firstConnectionId}`);
  const secondSelector = page.getByTestId(`gitlab-conn-select-${secondConnectionId}`);
  await expect(page.getByTestId("gitlab-guided-import-card")).toHaveCount(0);
  await expect(firstSelector).toHaveAttribute("aria-current", "true");
  await expect(firstSelector).toContainText("En attente");
  await expect(secondSelector).toContainText("Saine");
  await expect(secondSelector).not.toHaveAttribute("aria-current", "true");

  await secondSelector.click();
  await expect(page.getByTestId(`gitlab-conn-${secondConnectionId}`)).toBeVisible();
  await firstSelector.click();
  const firstCard = page.getByTestId(`gitlab-conn-${firstConnectionId}`);
  await expect(firstCard).toBeVisible();
  const sourceButton = firstCard.getByTestId(`open-connection-projects-${firstConnectionId}`);
  await expect(sourceButton).toHaveText("Parcourir les projets");
  await sourceButton.click();

  const modal = page.getByTestId("gitlab-project-list-dialog");
  await expect(modal).toBeVisible();
  await expect(modal.getByRole("heading")).toContainText("GitLab Production");
  await expect(firstCard.getByTestId(`gitlab-health-${firstConnectionId}`)).toContainText(
    "En attente",
  );
  await expect(secondSelector).toContainText("Saine");
  await expect(firstSelector).toHaveAttribute("aria-current", "true");
  await expect(secondSelector).not.toHaveAttribute("aria-current", "true");
  await expect(modal.locator("tbody tr")).toHaveCount(1000, { timeout: 30_000 });

  const selectAll = modal.getByTestId("gitlab-modal-select-all");
  await expect(selectAll).toHaveAttribute(
    "aria-label",
    "Tout sélectionner parmi 1000 projets disponibles",
  );
  await selectAll.check();
  await expect(modal.getByText("1000 projet(s) sélectionné(s) · 1000 affiché(s)")).toBeVisible();

  const importResponse = page.waitForResponse(
    (response) =>
      response.url() === `${apiBase}/${firstConnectionId}/import` &&
      response.request().method() === "POST",
  );
  await modal.getByTestId("gitlab-modal-import-selected").click();
  const response = await importResponse;
  expect(response.status()).toBe(201);
  expect(importedProjectIds).toHaveLength(1000);
  expect(importedProjectIds[0]).toBe(10001);
  expect(importedProjectIds.at(-1)).toBe(11000);
  expect(requestedPages).toEqual(
    expect.arrayContaining([1, 10, 11]),
  );
  await expect(modal).toBeHidden();
  await expect(page.getByTestId("gitlab-import-feedback")).toContainText("1000 projet(s) importé(s)");
});
