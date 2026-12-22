import { expect, test } from "@playwright/test";

import { startE2eServer, type E2eServerContext } from "./helpers/server-harness";

let server: E2eServerContext;

test.beforeAll(async () => {
  server = await startE2eServer();
});

test.afterAll(async () => {
  if (server) await server.stop();
});

test("organization, team, and member administration use dedicated dialogs", async ({ page }) => {
  await page.goto(server.baseUrl, { waitUntil: "networkidle" });
  await page.getByTestId("login-email-input").fill(server.adminEmail);
  await page.getByTestId("login-password-input").fill(server.adminPassword);
  await page.getByTestId("login-submit-btn").click();
  await expect(page.getByTestId("command-center-workbench")).toBeVisible();
  await page.getByTestId("admin-nav-organizations").click();

  await page.getByTestId("open-organization-modal").click();
  const organizationDialog = page.getByRole("dialog", { name: "Organisation" });
  await expect(organizationDialog).toBeVisible();
  await organizationDialog.getByTestId("organization-create-slug").fill("modal-org");
  await organizationDialog.getByTestId("organization-create-name").fill("Modal Organization");
  await organizationDialog.getByTestId("create-organization-btn").click();
  await expect(organizationDialog).toBeHidden();

  await page.getByTestId("open-teams-modal").click();
  const teamsDialog = page.getByRole("dialog", { name: "Équipes" });
  await expect(teamsDialog).toBeVisible();
  await teamsDialog.getByTestId("team-slug-input").fill("appsec-modal");
  await teamsDialog.getByTestId("team-name-input").fill("AppSec Modal");
  await teamsDialog.getByTestId("create-team-btn").click();
  await expect(teamsDialog.getByTestId("team-item-appsec-modal")).toBeVisible();
  await expect(teamsDialog.getByTestId("delete-team-appsec-modal")).toHaveClass(/cc-btn-danger/);
  await teamsDialog.getByTestId("edit-team-appsec-modal").click();
  await teamsDialog.getByTestId("team-name-input").fill("AppSec Updated");
  await teamsDialog.getByTestId("save-team-btn").click();
  await expect(teamsDialog.getByTestId("team-item-appsec-modal")).toContainText(
    "AppSec Updated",
  );
  await teamsDialog.getByRole("button", { name: "Fermer" }).click();

  await page.getByTestId("open-members-modal").click();
  const membersDialog = page.getByRole("dialog", { name: "Membres & comptes locaux" });
  await expect(membersDialog).toBeVisible();
  await membersDialog.getByTestId("local-user-email").fill("local-user@modal.test");
  await membersDialog.getByTestId("local-user-name").fill("Local Modal User");
  await membersDialog.getByTestId("local-user-password").fill("Local-Modal-User-2026!");
  await membersDialog.getByTestId("create-local-user-btn").click();
  const memberRow = membersDialog.getByTestId("org-member-local-user@modal.test");
  await expect(memberRow).toContainText("Developer");
  await memberRow.getByTestId("edit-member-role").click();
  await membersDialog.getByTestId("member-role-select").selectOption("viewer");
  await membersDialog.getByTestId("save-member-role-btn").click();
  await expect(memberRow).toContainText("Viewer");
});
