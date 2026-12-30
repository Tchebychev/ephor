import { expect, test } from "@playwright/test";

import { loginViaUi, startE2eServer, type E2eServerContext } from "./helpers/server-harness";

let server: E2eServerContext;

test.beforeAll(async () => {
  server = await startE2eServer();
});

test.afterAll(async () => {
  if (server) await server.stop();
});

test("organization, team, and member administration use dedicated dialogs", async ({ page }) => {
  await loginViaUi(page, server);
  await page.getByTestId("admin-nav-organizations").click();

  const organizationEndpoint = `${server.baseUrl}/api/v1/organizations`;
  const organizationSlugAttempts: string[] = [];
  await page.route(organizationEndpoint, async (route) => {
    if (route.request().method() !== "POST") {
      await route.continue();
      return;
    }

    const requestBody = route.request().postDataJSON() as { slug: string };
    organizationSlugAttempts.push(requestBody.slug);
    if (organizationSlugAttempts.length === 1) {
      await route.fulfill({
        status: 409,
        contentType: "application/json",
        body: JSON.stringify({ error: "conflict", message: "Organization slug already exists" }),
      });
      return;
    }
    await route.continue();
  });

  await page.getByTestId("open-organization-modal").click();
  const organizationDialog = page.getByRole("dialog", { name: "Organisation" });
  await expect(organizationDialog).toBeVisible();
  await expect(organizationDialog.getByTestId("organization-create-slug")).toHaveCount(0);
  await organizationDialog.getByTestId("organization-create-name").fill("Modal Organization");
  const organizationCreated = page.waitForResponse(
    (response) =>
      response.url() === organizationEndpoint &&
      response.request().method() === "POST" &&
      response.status() === 201,
  );
  const teamsLoaded = page.waitForResponse(
    (response) =>
      response.url().endsWith("/api/v1/organizations/modal-organization-2/teams") &&
      response.request().method() === "GET" &&
      response.status() === 200,
  );
  await organizationDialog.getByTestId("create-organization-btn").click();
  const organizationResponse = await organizationCreated;
  expect(organizationResponse.request().postDataJSON()).toMatchObject({
    slug: "modal-organization-2",
    name: "Modal Organization",
  });
  expect(organizationSlugAttempts).toEqual(["modal-organization", "modal-organization-2"]);
  await expect(organizationDialog).toBeHidden();
  await expect(page.getByTestId("admin-page")).toContainText("(modal-organization-2)");
  await teamsLoaded;

  await page.getByTestId("open-teams-modal").click();
  const teamsDialog = page.getByRole("dialog", { name: "Équipes" });
  await expect(teamsDialog).toBeVisible();
  await expect(teamsDialog.getByTestId("team-slug-input")).toHaveCount(0);
  await teamsDialog.getByTestId("team-name-input").fill("Équipe AppSec");
  const teamCreated = page.waitForResponse(
    (response) =>
      response.url().endsWith("/api/v1/organizations/modal-organization-2/teams") &&
      response.request().method() === "POST",
  );
  await teamsDialog.getByTestId("create-team-btn").click();
  const teamResponse = await teamCreated;
  expect(teamResponse.request().postDataJSON()).toMatchObject({
    slug: "equipe-appsec",
    name: "Équipe AppSec",
  });
  await expect(teamsDialog.getByTestId("team-item-equipe-appsec")).toBeVisible();
  const teamActions = teamsDialog
    .getByTestId("team-item-equipe-appsec")
    .locator(".cc-admin-section-actions");
  await expect(teamActions).toHaveCSS("gap", "8px");
  await expect(teamsDialog.getByTestId("delete-team-equipe-appsec")).toHaveClass(/cc-btn-danger/);

  await teamsDialog.getByTestId("team-name-input").fill("Équipe AppSec");
  const duplicateTeamCreated = page.waitForResponse(
    (response) =>
      response.url().endsWith("/api/v1/organizations/modal-organization-2/teams") &&
      response.request().method() === "POST",
  );
  await teamsDialog.getByTestId("create-team-btn").click();
  const duplicateTeamResponse = await duplicateTeamCreated;
  expect(duplicateTeamResponse.request().postDataJSON()).toMatchObject({
    slug: "equipe-appsec-2",
    name: "Équipe AppSec",
  });
  await expect(teamsDialog.getByTestId("team-item-equipe-appsec-2")).toBeVisible();

  await teamsDialog.getByTestId("edit-team-equipe-appsec").click();
  await teamsDialog.getByTestId("team-name-input").fill("AppSec Updated");
  await teamsDialog.getByTestId("save-team-btn").click();
  await expect(teamsDialog.getByTestId("team-item-equipe-appsec")).toContainText(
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
