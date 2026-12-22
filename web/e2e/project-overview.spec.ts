import { expect, test } from "@playwright/test";

import { startE2eServer, type E2eServerContext } from "./helpers/server-harness";
import type { ProjectResponse } from "../src/types/domain";

let server: E2eServerContext;

test.beforeAll(async () => {
  server = await startE2eServer();
});

test.afterAll(async () => {
  await server?.stop();
});

test("project views show SCM integration, health labels, and risk-first sorting", async ({
  page,
}) => {
  await page.route(
    `${server.baseUrl}/api/v1/organizations/${server.orgSlug}/projects`,
    async (route) => {
      if (route.request().method() !== "GET") {
        await route.continue();
        return;
      }

      const response = await route.fetch();
      const projects = (await response.json()) as ProjectResponse[];
      const template = projects[0];
      expect(template).toBeDefined();
      const mockedProjects: ProjectResponse[] = [
        {
          ...template,
          id: "11111111-1111-4111-8111-111111111111",
          slug: "critical-repo",
          name: "Critical Repo",
          scm_provider: "github",
          scm_repo_full_name: "acme/critical-repo",
          open_alerts_count: 5,
          critical_alerts_count: 2,
        },
        {
          ...template,
          id: "22222222-2222-4222-8222-222222222222",
          slug: "vulnerable-repo",
          name: "Vulnerable Repo",
          scm_provider: "gitlab",
          scm_repo_full_name: "acme/vulnerable-repo",
          open_alerts_count: 3,
          critical_alerts_count: 0,
        },
        {
          ...template,
          id: "33333333-3333-4333-8333-333333333333",
          slug: "healthy-repo",
          name: "Healthy Repo",
          scm_provider: null,
          scm_repo_full_name: null,
          open_alerts_count: 0,
          critical_alerts_count: 0,
        },
      ];
      await route.fulfill({ response, json: mockedProjects });
    },
  );

  await page.goto(`${server.baseUrl}/?org=${server.orgSlug}`);
  await page.getByTestId("login-email-input").fill(server.adminEmail);
  await page.getByTestId("login-password-input").fill(server.adminPassword);
  await page.getByTestId("login-submit-btn").click();
  await expect(page.getByTestId("command-center-workbench")).toBeVisible();
  const sidebarText = await page.getByTestId("left-rail").innerText();
  expect(sidebarText.indexOf("Projets")).toBeLessThan(sidebarText.indexOf("Toutes les alertes"));
  await page.getByTestId("scope-projects-btn").click();

  const critical = page.getByTestId("project-overview-row-critical-repo");
  const vulnerable = page.getByTestId("project-overview-row-vulnerable-repo");
  const healthy = page.getByTestId("project-overview-row-healthy-repo");
  await expect(critical).toContainText("Critique");
  await expect(vulnerable).toContainText("Vulnérable");
  await expect(healthy).toContainText("Sain");
  await expect(critical).toContainText("GitHub / GHES");
  await expect(vulnerable).toContainText("GitLab");
  await expect(
    page.getByTestId("project-overview-integration-vulnerable-repo"),
  ).toHaveAttribute("title", "acme/vulnerable-repo");

  const riskOrder = await page
    .locator('[data-testid^="project-overview-row-"]')
    .evaluateAll((rows) => rows.map((row) => row.getAttribute("data-testid")));
  expect(riskOrder).toEqual([
    "project-overview-row-critical-repo",
    "project-overview-row-vulnerable-repo",
    "project-overview-row-healthy-repo",
  ]);

  await page.locator("#projects-sort-select").selectOption("name_asc");
  const alphabeticalOrder = await page
    .locator('[data-testid^="project-overview-row-"]')
    .evaluateAll((rows) => rows.map((row) => row.getAttribute("data-testid")));
  expect(alphabeticalOrder).toEqual([
    "project-overview-row-critical-repo",
    "project-overview-row-healthy-repo",
    "project-overview-row-vulnerable-repo",
  ]);

  await page.goto(`${server.baseUrl}/admin/projects`);
  await expect(page.getByTestId("project-row-vulnerable-repo")).toContainText("GitLab");
  await expect(page.getByTestId("project-row-vulnerable-repo")).toContainText(
    "acme/vulnerable-repo",
  );
});
