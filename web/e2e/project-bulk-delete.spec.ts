import assert from "node:assert/strict";
import { expect, test, type Page } from "@playwright/test";

import { startE2eServer, type E2eServerContext } from "./helpers/server-harness";

let server: E2eServerContext;

test.beforeAll(async () => {
  server = await startE2eServer();
});

test.afterAll(async () => {
  await server?.stop();
});

async function login(page: Page, email: string, password: string) {
  await page.goto(`${server.baseUrl}/admin/projects`);
  await page.getByTestId("login-email-input").fill(email);
  await page.getByTestId("login-password-input").fill(password);
  await page.getByTestId("login-submit-btn").click();
  await expect(page.getByTestId("admin-page")).toBeVisible();
}

test("project bulk selection is only available to organization admins", async ({ page }) => {
  await login(page, server.devEmail, server.devPassword);

  await expect(page.getByTestId("select-all-projects")).toHaveCount(0);
  await expect(page.getByTestId("bulk-delete-projects")).toHaveCount(0);
});

test("admins can select projects, cancel, then confirm an atomic bulk deletion", async ({
  page,
}) => {
  await login(page, server.adminEmail, server.adminPassword);
  await expect(page.getByTestId(`project-row-${server.projectSlug}`)).toBeVisible();

  async function createProject(slug: string, name: string) {
    await page.getByTestId("open-project-create-modal").click();
    const editor = page.getByTestId("project-editor-modal");
    await expect(editor.getByTestId("project-slug-input")).toHaveCount(0);
    await editor.getByTestId("project-name-input").fill(name);
    const created = page.waitForResponse(
      (response) =>
        response.url().endsWith(`/api/v1/organizations/${server.orgSlug}/projects`) &&
        response.request().method() === "POST",
    );
    await editor.getByTestId("create-project-btn").click();
    const response = await created;
    expect(response.request().postDataJSON()).toMatchObject({ slug });
    await expect(editor).toBeHidden();
    await expect(page.getByTestId(`project-row-${slug}`)).toBeVisible();
  }

  await createProject("bulk-delete-target", "Bulk Delete Target");
  await createProject("bulk-keep", "Bulk Keep");

  await expect(page.getByTestId("bulk-delete-projects")).toHaveCount(0);
  await page.getByTestId("select-all-projects").check();
  await expect(page.getByText("3 projets sélectionnés")).toBeVisible();
  await page.getByTestId("select-project-bulk-keep").uncheck();
  await expect(page.getByText("2 projets sélectionnés")).toBeVisible();
  await expect(page.getByTestId("select-all-projects")).toHaveAttribute("aria-checked", "mixed");

  await page.setViewportSize({ width: 320, height: 640 });
  const toolbarBox = await page.getByTestId("project-bulk-actions").boundingBox();
  assert(toolbarBox, "The bulk actions toolbar should remain visible on mobile");
  expect(toolbarBox.x).toBeGreaterThanOrEqual(0);
  expect(toolbarBox.x + toolbarBox.width).toBeLessThanOrEqual(320);

  let deleteRequests = 0;
  const onRequest = (request: { url: () => string; method: () => string }) => {
    if (
      request.url().endsWith("/projects/bulk-delete") &&
      request.method() === "POST"
    ) {
      deleteRequests++;
    }
  };
  page.on("request", onRequest);

  const dialog = page.getByRole("alertdialog");
  await page.getByTestId("bulk-delete-projects").click();
  await expect(dialog.getByRole("heading", { name: "Supprimer 2 projets ?" })).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(dialog).toHaveCount(0);
  expect(deleteRequests).toBe(0);
  await expect(page.getByTestId("select-project-bulk-delete-target")).toBeChecked();
  await expect(page.getByTestId("select-project-payments-api")).toBeChecked();

  await page.getByTestId("bulk-delete-projects").click();
  const deleted = page.waitForResponse(
    (response) =>
      response.url().endsWith("/projects/bulk-delete") &&
      response.request().method() === "POST",
  );
  await dialog.getByTestId("confirm-dialog-confirm").click();
  const response = await deleted;
  expect(response.status()).toBe(200);
  expect(await response.json()).toMatchObject({ deleted_count: 2 });
  page.off("request", onRequest);

  await expect(page.getByTestId("project-row-payments-api")).toHaveCount(0);
  await expect(page.getByTestId("project-row-bulk-delete-target")).toHaveCount(0);
  await expect(page.getByTestId("project-row-bulk-keep")).toBeVisible();
  await expect(page.getByTestId("bulk-delete-projects")).toHaveCount(0);
});
