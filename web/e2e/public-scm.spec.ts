import { expect, test } from "@playwright/test";

import { startE2eServer, type E2eServerContext } from "./helpers/server-harness";

let server: E2eServerContext;

test.beforeAll(async () => {
  server = await startE2eServer();
});

test.afterAll(async () => {
  if (server) await server.stop();
});

test("Admin enables public repositories and imports a repository after a fresh probe", async ({
  page,
}) => {
  const organizationPath = `/api/v1/organizations/${encodeURIComponent(server.orgSlug)}/integrations/public-scm`;
  await page.route(`**${organizationPath}/probe`, async (route) => {
    expect(route.request().postDataJSON()).toEqual({
      url: "https://github.com/octo/ephor",
      force_refresh: false,
    });
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({
        provider: "github",
        repo_full_name: "octo/ephor",
        external_repo_id: "12345",
        web_url: "https://github.com/octo/ephor",
        clone_url: "https://github.com/octo/ephor.git",
        default_branch: "main",
        references: [{ name: "main", kind: "branch", last_activity_at: null }],
        source_mode: "git_smart_http_v2",
        is_cached: false,
        is_stale: false,
        checked_at: "2026-12-27T00:00:00Z",
        expires_at: "2026-12-27T00:10:00Z",
      }),
    });
  });
  await page.route(`**${organizationPath}/import`, async (route) => {
    expect(route.request().postDataJSON()).toMatchObject({
      url: "https://github.com/octo/ephor",
      slug: "open-source-ephor",
      name: "Ephor",
    });
    await route.fulfill({
      status: 201,
      contentType: "application/json",
      body: JSON.stringify({
        project: { name: "Ephor", slug: "open-source-ephor" },
        provider: "github",
        external_repo_id: "12345",
        repo_full_name: "octo/ephor",
      }),
    });
  });

  await page.goto(server.baseUrl, { waitUntil: "networkidle" });
  await page.getByTestId("login-email-input").fill(server.adminEmail);
  await page.getByTestId("login-password-input").fill(server.adminPassword);
  await page.getByTestId("login-submit-btn").click();
  await expect(page.getByTestId("command-center-workbench")).toBeVisible();
  await page.getByTestId("admin-nav-projects").click();

  await expect(page.getByTestId("public-scm-settings-card")).toBeVisible();
  await expect(page.getByTestId("public-scm-enabled-status")).toContainText("Désactivé");
  await page.getByTestId("public-scm-enabled").check();
  const settingsSaved = page.waitForResponse(
    (response) =>
      response.url().endsWith(organizationPath) &&
      response.request().method() === "PATCH" &&
      response.status() === 200,
  );
  await page.getByTestId("save-public-scm-settings").click();
  await settingsSaved;
  await expect(page.getByTestId("public-scm-enabled-status")).toContainText("Activé");

  await page.getByTestId("open-public-repository-import").click();
  const dialog = page.getByTestId("public-repository-import-dialog");
  await expect(dialog).toBeVisible();
  await dialog.getByTestId("public-repository-url").fill("https://github.com/octo/ephor");
  await dialog.getByTestId("public-repository-probe").click();
  await expect(dialog.getByTestId("public-repository-probe-result")).toContainText("octo/ephor");
  await expect(dialog.getByTestId("public-repository-probe-result")).toContainText("12345");
  await dialog.getByTestId("public-repository-project-name").fill("Ephor");
  await dialog.getByTestId("public-repository-project-slug").fill("open-source-ephor");

  const importRequest = page.waitForRequest(
    (request) =>
      request.url().endsWith(`${organizationPath}/import`) && request.method() === "POST",
  );
  await dialog.getByTestId("public-repository-import").click();
  await importRequest;
  await expect(dialog).toBeHidden();
  await expect(page.getByTestId("public-scm-import-section")).toContainText(
    "Ephor (open-source-ephor) importé",
  );
});
