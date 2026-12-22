import { expect, test } from "@playwright/test";

import { startE2eServer, type E2eServerContext } from "./helpers/server-harness";

let server: E2eServerContext;

test.beforeAll(async () => {
  server = await startE2eServer();
});

test.afterAll(async () => {
  if (server) await server.stop();
});

test("projects accept freeform key/value tags and suggest organization keys", async ({ page }) => {
  await page.goto(server.baseUrl, { waitUntil: "networkidle" });
  await page.getByTestId("login-email-input").fill(server.adminEmail);
  await page.getByTestId("login-password-input").fill(server.adminPassword);
  await page.getByTestId("login-submit-btn").click();
  await expect(page.getByTestId("command-center-workbench")).toBeVisible();
  await page.getByTestId("admin-nav-projects").click();

  await page.getByTestId("open-project-create-modal").click();
  const editor = page.getByTestId("project-editor-modal");
  await expect(editor).toBeVisible();
  await expect(editor).toContainText("Security Gate");
  await expect(editor).toContainText("Default (HIGH)");
  await expect(editor.getByTestId("project-slug-input")).toHaveCount(0);
  await editor.getByTestId("project-name-input").fill("Tag Source");
  await editor.getByTestId("project-tag-key-input").fill("team");
  await editor.getByTestId("project-tag-value-input").fill("security");
  await editor.getByTestId("add-project-tag-btn").click();
  const sourceCreated = page.waitForResponse(
    (response) =>
      response.url().endsWith(`/api/v1/organizations/${server.orgSlug}/projects`) &&
      response.request().method() === "POST",
  );
  await editor.getByTestId("create-project-btn").click();
  const sourceResponse = await sourceCreated;
  expect(sourceResponse.request().postDataJSON()).toMatchObject({ slug: "tag-source" });
  await expect(editor).toBeHidden();
  await expect(page.getByTestId("project-row-tag-source")).toContainText("team");
  await expect(page.getByTestId("project-row-tag-source")).toContainText("security");

  await page.getByTestId("open-project-create-modal").click();
  await expect(editor.getByTestId("project-slug-input")).toHaveCount(0);
  await editor.getByTestId("project-name-input").fill("Tag Source");
  const duplicateSourceCreated = page.waitForResponse(
    (response) =>
      response.url().endsWith(`/api/v1/organizations/${server.orgSlug}/projects`) &&
      response.request().method() === "POST",
  );
  await editor.getByTestId("create-project-btn").click();
  const duplicateSourceResponse = await duplicateSourceCreated;
  expect(duplicateSourceResponse.request().postDataJSON()).toMatchObject({
    slug: "tag-source-2",
    name: "Tag Source",
  });
  await expect(editor).toBeHidden();
  await expect(page.getByTestId("project-row-tag-source-2")).toBeVisible();

  await page.getByTestId("open-project-create-modal").click();
  await expect(editor.getByTestId("project-slug-input")).toHaveCount(0);
  await editor.getByTestId("project-name-input").fill("Tag Target");
  await editor.getByTestId("create-project-btn").click();
  await expect(editor).toBeHidden();

  await page.getByTestId("edit-project-tag-target").click();
  await expect(editor).toBeVisible();
  await expect(
    editor.getByTestId("project-tag-key-list").locator('option[value="team"]'),
  ).toHaveCount(1);
  await editor.getByTestId("project-tag-key-input").fill("team");
  await editor.getByTestId("project-tag-value-input").fill("platform");
  await editor.getByTestId("add-project-tag-btn").click();
  await editor.getByTestId("project-tag-key-input").fill("environment");
  await editor.getByTestId("project-tag-value-input").fill("production");
  await editor.getByTestId("add-project-tag-btn").click();
  await editor.getByTestId("save-project-btn").click();
  await expect(editor).toBeHidden();
  const targetRow = page.getByTestId("project-row-tag-target");
  await expect(page.getByTestId("projects-table-card")).toContainText("Security Gate");
  await expect(targetRow).toContainText("Default (HIGH)");
  await expect(targetRow).toContainText("team");
  await expect(targetRow).toContainText("platform");
  await expect(targetRow).toContainText("environment");
  await expect(targetRow).toContainText("production");
  await expect(targetRow.getByTestId("delete-project-tag-target")).toHaveClass(/cc-btn-danger/);
});
