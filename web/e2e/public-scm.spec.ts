import { expect, test } from "@playwright/test";

import { startE2eServer, type E2eServerContext } from "./helpers/server-harness";

let server: E2eServerContext;

test.beforeAll(async () => {
  server = await startE2eServer();
});

test.afterAll(async () => {
  if (server) await server.stop();
});

test("Admin manages public repositories from the matching SCM menu", async ({ page }) => {
  const organizationPath = `/api/v1/organizations/${encodeURIComponent(server.orgSlug)}/integrations/public-scm`;
  await page.route(`**${organizationPath}`, async (route) => {
    if (route.request().method() !== "GET") {
      await route.continue();
      return;
    }
    const now = Date.now();
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({
        has_github_token: false,
        has_gitlab_token: false,
        inventory_cache_ttl_secs: 600,
        max_active_scan_jobs: 0,
        rate_limits: [
          {
            provider: "github",
            channel: "api",
            is_authenticated: false,
            limit: 60,
            remaining: 58,
            reset_at: new Date(now + 3_600_000).toISOString(),
            cooldown_until: null,
            next_request_at: new Date(now + 2_000).toISOString(),
            updated_at: new Date(now).toISOString(),
          },
          {
            provider: "github",
            channel: "git",
            is_authenticated: false,
            limit: null,
            remaining: null,
            reset_at: null,
            cooldown_until: null,
            next_request_at: null,
            updated_at: null,
          },
          {
            provider: "gitlab",
            channel: "api",
            is_authenticated: false,
            limit: 60,
            remaining: 52,
            reset_at: new Date(now + 3_600_000).toISOString(),
            cooldown_until: null,
            next_request_at: null,
            updated_at: new Date(now).toISOString(),
          },
          {
            provider: "gitlab",
            channel: "git",
            is_authenticated: false,
            limit: null,
            remaining: null,
            reset_at: null,
            cooldown_until: null,
            next_request_at: null,
            updated_at: null,
          },
        ],
      }),
    });
  });
  await page.route(`**${organizationPath}/import`, async (route) => {
    const request = route.request().postDataJSON();
    if (request.url === "https://github.com/octo/ephor") {
      expect(request).toEqual({ url: "https://github.com/octo/ephor" });
      await route.fulfill({
        status: 201,
        contentType: "application/json",
        body: JSON.stringify({
          project: { name: "ephor", slug: "ephor" },
          provider: "github",
          external_repo_id: "12345",
          repo_full_name: "octo/ephor",
          scan_job_ids: ["6ce0e7e8-6f8a-41f0-b73d-215ca877a4b9"],
        }),
      });
      return;
    }
    expect(request).toEqual({ url: "https://gitlab.com/acme/platform" });
    await route.fulfill({
      status: 201,
      contentType: "application/json",
      body: JSON.stringify({
        project: { name: "platform", slug: "platform" },
        provider: "gitlab",
        external_repo_id: "67890",
        repo_full_name: "acme/platform",
        scan_job_ids: ["a29015e0-91d2-48bc-a237-7d25d5ac465c"],
      }),
    });
  });

  await page.goto(server.baseUrl, { waitUntil: "networkidle" });
  await page.getByTestId("login-email-input").fill(server.adminEmail);
  await page.getByTestId("login-password-input").fill(server.adminPassword);
  await page.getByTestId("login-submit-btn").click();
  await expect(page.getByTestId("command-center-workbench")).toBeVisible();
  await page.getByTestId("admin-nav-github").click();

  await expect(page.getByTestId("scm-source-mode-public-github")).toHaveAttribute(
    "aria-pressed",
    "true",
  );
  await page.getByTestId("scm-source-mode-private-github").click();
  await expect(page.getByTestId("gh-installations-list")).toBeVisible();
  await page.getByTestId("scm-source-mode-public-github").click();
  await expect(page.getByTestId("public-scm-settings-card")).toBeVisible();
  await expect(page.getByTestId("public-scm-max-active-jobs")).toHaveValue("0");
  await expect(page.getByTestId("public-scm-quota-card-github")).toContainText("58 / 60");
  await expect(page.getByTestId("public-scm-quota-card-github")).toContainText(
    "facultatif",
  );
  await page.setViewportSize({ width: 320, height: 800 });
  const quotaCard = page.getByTestId("public-scm-quota-card-github");
  await expect(quotaCard).toBeVisible();
  expect(
    await quotaCard.evaluate((element) => element.scrollWidth <= element.clientWidth),
  ).toBe(true);
  const tokenGuidance = page.getByTestId("public-scm-github-token-guidance");
  await expect(tokenGuidance).toBeVisible();
  expect(
    await tokenGuidance.evaluate((element) => element.scrollWidth <= element.clientWidth),
  ).toBe(true);
  await page.setViewportSize({ width: 1440, height: 900 });
  await expect(page.getByTestId("public-scm-github-token")).toBeVisible();
  await expect(page.getByTestId("public-scm-github-token-guidance")).toContainText(
    "Aucun scope",
  );
  await expect(page.getByTestId("public-scm-github-token-guidance")).toContainText(
    "public_repo",
  );
  await expect(page.getByTestId("public-scm-gitlab-token")).toHaveCount(0);
  await expect(page.getByTestId("public-scm-enabled")).toHaveCount(0);
  await expect(page.getByTestId("open-public-repository-import-github")).toBeEnabled();

  await page.getByTestId("open-public-repository-import-github").click();
  const githubDialog = page.getByTestId("public-repository-import-dialog");
  await expect(githubDialog).toBeVisible();
  await expect(
    githubDialog.getByRole("heading", { name: "Importer un dépôt public GitHub" }),
  ).toBeVisible();
  await expect(githubDialog.getByTestId("public-repository-probe")).toHaveCount(0);
  await expect(githubDialog.getByTestId("public-repository-project-name")).toHaveCount(0);
  await expect(githubDialog.getByTestId("public-repository-project-slug")).toHaveCount(0);
  await expect(githubDialog.getByTestId("public-repository-subpath")).toHaveCount(0);
  await expect(githubDialog.getByTestId("public-repository-initial-scan")).toHaveCount(0);
  await githubDialog.getByTestId("public-repository-url").fill("https://gitlab.com/acme/platform");
  await githubDialog.getByTestId("public-repository-import").click();
  await expect(githubDialog.getByTestId("public-repository-provider-error")).toContainText(
    "GitHub.com",
  );

  await githubDialog.getByTestId("public-repository-url").fill("https://github.com/octo/ephor");

  const githubImportRequest = page.waitForRequest(
    (request) =>
      request.url().endsWith(`${organizationPath}/import`) && request.method() === "POST",
  );
  await githubDialog.getByTestId("public-repository-import").click();
  await githubImportRequest;
  await expect(githubDialog).toBeHidden();
  await expect(page.getByTestId("public-scm-provider-github")).toContainText(
    "Analyse serveur initiale mise en file",
  );

  await page.getByTestId("admin-nav-gitlab").click();
  await expect(page.getByTestId("scm-source-mode-public-gitlab")).toHaveAttribute(
    "aria-pressed",
    "true",
  );
  await page.getByTestId("scm-source-mode-private-gitlab").click();
  await expect(page.getByTestId("gitlab-connections-list")).toBeVisible();
  await page.getByTestId("scm-source-mode-public-gitlab").click();
  await expect(page.getByTestId("public-scm-settings-card")).toBeVisible();
  await expect(page.getByTestId("public-scm-gitlab-token")).toBeVisible();
  await expect(page.getByTestId("public-scm-gitlab-token-guidance")).toContainText(
    "read_user",
  );
  await expect(page.getByTestId("public-scm-gitlab-token-guidance")).toContainText(
    "read_api",
  );
  await expect(page.getByTestId("public-scm-gitlab-token-guidance")).toContainText(
    "read_repository",
  );
  await expect(page.getByTestId("public-scm-github-token")).toHaveCount(0);
  await expect(page.getByTestId("public-scm-enabled")).toHaveCount(0);
  await expect(page.getByTestId("open-public-repository-import-gitlab")).toBeEnabled();
  await page.getByTestId("open-public-repository-import-gitlab").click();
  const gitlabDialog = page.getByTestId("public-repository-import-dialog");
  await expect(gitlabDialog).toBeVisible();
  await expect(
    gitlabDialog.getByRole("heading", { name: "Importer un dépôt public GitLab" }),
  ).toBeVisible();
  await expect(gitlabDialog.getByTestId("public-repository-probe")).toHaveCount(0);
  await expect(gitlabDialog.getByTestId("public-repository-project-name")).toHaveCount(0);
  await expect(gitlabDialog.getByTestId("public-repository-project-slug")).toHaveCount(0);
  await expect(gitlabDialog.getByTestId("public-repository-subpath")).toHaveCount(0);
  await expect(gitlabDialog.getByTestId("public-repository-initial-scan")).toHaveCount(0);
  await gitlabDialog.getByTestId("public-repository-url").fill("https://gitlab.com/acme/platform");

  const gitlabImportRequest = page.waitForRequest(
    (request) =>
      request.url().endsWith(`${organizationPath}/import`) && request.method() === "POST",
  );
  await gitlabDialog.getByTestId("public-repository-import").click();
  await gitlabImportRequest;
  await expect(gitlabDialog).toBeHidden();
  await expect(page.getByTestId("public-scm-provider-gitlab")).toContainText(
    "platform (platform) importé",
  );
  await expect(page.getByTestId("public-scm-provider-gitlab")).toContainText(
    "Analyse serveur initiale mise en file",
  );
});

test("public SCM local pacing errors explain their cause and retry delay", async ({ page }) => {
  const organizationPath = `/api/v1/organizations/${encodeURIComponent(server.orgSlug)}/integrations/public-scm`;
  let importRequests = 0;
  await page.route(`**${organizationPath}/import`, async (route) => {
    importRequests += 1;
    if (importRequests === 1) {
      await route.fulfill({
        status: 429,
        headers: { "Retry-After": "1" },
        contentType: "application/json",
        body: JSON.stringify({
          error: "public_scm_local_pacing",
          message: "public SCM request is delayed by Ephor's local pacing policy",
          retry_after_secs: 3,
        }),
      });
      return;
    }
    if (importRequests === 2) {
      await route.fulfill({
        status: 429,
        headers: { "Retry-After": "2" },
        contentType: "application/json",
        body: JSON.stringify({
          error: "public_scm_provider_rate_limited",
          message: "public SCM provider rate-limited this API request",
        }),
      });
      return;
    }
    await route.fulfill({
      status: 201,
      contentType: "application/json",
      body: JSON.stringify({
        project: { name: "ephor", slug: "ephor" },
        provider: "github",
        repo_full_name: "octo/ephor",
        external_repo_id: "12345",
        scan_job_ids: ["a29015e0-91d2-48bc-a237-7d25d5ac465c"],
      }),
    });
  });

  await page.goto(server.baseUrl, { waitUntil: "networkidle" });
  await page.getByTestId("login-email-input").fill(server.adminEmail);
  await page.getByTestId("login-password-input").fill(server.adminPassword);
  await page.getByTestId("login-submit-btn").click();
  await expect(page.getByTestId("command-center-workbench")).toBeVisible();
  await page.getByTestId("admin-nav-github").click();
  await page.getByTestId("scm-source-mode-public-github").click();
  await page.getByTestId("open-public-repository-import-github").click();

  const dialog = page.getByTestId("public-repository-import-dialog");
  await dialog.getByTestId("public-repository-url").fill("https://github.com/octo/ephor");
  await dialog.getByTestId("public-repository-import").click();
  await expect(dialog.getByRole("alert")).toContainText("Ephor a temporairement ralenti");
  const retry = dialog.getByTestId("public-scm-retry");
  await expect(retry).toBeDisabled();
  await expect(retry).toContainText("Réessayer dans 3 s");
  await expect(retry).toBeEnabled({ timeout: 6_000 });
  await retry.click();
  await expect(dialog.getByRole("alert")).toContainText(
    "Le fournisseur SCM a réellement limité cette requête.",
  );
  await expect(retry).toBeDisabled();
  await expect(retry).toContainText("Réessayer dans 2 s");
  await expect(retry).toBeEnabled({ timeout: 6_000 });
  await retry.click();
  await expect(dialog).toBeHidden();
  expect(importRequests).toBe(3);
});

test("Admin can manage existing projects without creating an empty project", async ({ page }) => {
  await page.goto(server.baseUrl, { waitUntil: "networkidle" });
  await page.getByTestId("login-email-input").fill(server.adminEmail);
  await page.getByTestId("login-password-input").fill(server.adminPassword);
  await page.getByTestId("login-submit-btn").click();
  await expect(page.getByTestId("command-center-workbench")).toBeVisible();
  await page.getByTestId("admin-nav-projects").click();

  await expect(page.getByTestId(`project-row-${server.projectSlug}`)).toBeVisible();
  await expect(page.getByTestId("open-project-create-modal")).toHaveCount(0);
});
