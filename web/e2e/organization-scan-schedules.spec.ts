import { expect, test } from "@playwright/test";

import { startE2eServer, type E2eServerContext } from "./helpers/server-harness";

let server: E2eServerContext;

test.beforeAll(async () => {
  server = await startE2eServer();
});

test.afterAll(async () => {
  await server?.stop();
});

test("Admin configures cron ScanJobs for all or selected organization projects", async ({ page }) => {
  const organizationPath = `/api/v1/organizations/${encodeURIComponent(server.orgSlug)}`;
  const schedules: Array<Record<string, unknown>> = [];
  await page.route(`**${organizationPath}/scan-schedules`, async (route) => {
    if (route.request().method() === "GET") {
      await route.fulfill({ json: schedules });
      return;
    }
    const request = route.request().postDataJSON() as Record<string, unknown>;
    expect(request.cron_expr).toBe("0 2 * * *");
    expect(request.timezone).toBe("UTC");
    expect(request.enabled).toBe(true);
    const schedule = {
      id: `schedule-${schedules.length + 1}`,
      organization_id: "a0b7b188-ec9b-42da-a00d-c06f944bf05a",
      all_projects: request.all_projects,
      project_ids: request.project_ids,
      ref_kind: "branch",
      ref_short_name: null,
      git_ref: null,
      cron_expr: request.cron_expr,
      timezone: request.timezone,
      pillars: ["sast", "sca", "secrets"],
      enabled: true,
      next_run_at: new Date(Date.now() + 3_600_000).toISOString(),
      last_run_at: null,
      created_at: new Date().toISOString(),
      updated_at: new Date().toISOString(),
    };
    schedules.push(schedule);
    await route.fulfill({ status: 201, json: schedule });
  });
  await page.route(`**${organizationPath}/scan-schedules/preview`, async (route) => {
    await route.fulfill({
      status: 200,
      json: {
        cron_expr: "0 2 * * *",
        timezone: "UTC",
        next_runs: [new Date(Date.now() + 3_600_000).toISOString()],
      },
    });
  });

  await page.goto(`${server.baseUrl}/admin/scan-schedules`);
  await expect(page.getByText("Session cookie HttpOnly")).toHaveCount(0);
  await expect(page.getByText("100% self-hosted · Zéro CDN")).toHaveCount(0);
  await page.getByTestId("login-email-input").fill(server.adminEmail);
  await page.getByTestId("login-password-input").fill(server.adminPassword);
  await page.getByTestId("login-submit-btn").click();
  await expect(page.getByTestId("admin-page")).toBeVisible();
  const scheduleTab = page.getByTestId("organization-scan-schedules-tab");
  await expect(scheduleTab).toBeVisible();
  const typography = await scheduleTab.evaluate((element) => ({
    base: getComputedStyle(element).fontSize,
    fieldLabels: Array.from(element.querySelectorAll(".cc-wizard-field"), (field) =>
      getComputedStyle(field).fontSize,
    ),
    fieldInputs: Array.from(element.querySelectorAll(".cc-wizard-field .cc-input"), (input) =>
      getComputedStyle(input).fontSize,
    ),
  }));
  expect(typography.base).toBe("12px");
  expect(typography.fieldLabels).toEqual(["12px", "12px"]);
  expect(typography.fieldInputs).toEqual(["12px", "12px"]);
  await page.setViewportSize({ width: 320, height: 800 });
  expect(
    await scheduleTab.evaluate((element) => element.scrollWidth <= element.clientWidth),
  ).toBe(true);
  await page.setViewportSize({ width: 1440, height: 900 });
  await expect(page.getByTestId("organization-scan-schedule-project-payments-api")).toBeVisible();

  await page.getByTestId("organization-scan-schedule-project-payments-api").check();
  await page.getByTestId("preview-organization-scan-schedule").click();
  await expect(page.getByTestId("organization-scan-schedule-preview")).toContainText(
    "Prochaines exécutions",
  );
  await page.getByTestId("save-organization-scan-schedule").click();
  await expect(page.getByTestId("organization-scan-schedule-schedule-1")).toContainText(
    "payments-api",
  );

  await page.getByTestId("organization-scan-schedule-scope-all").check();
  await page.getByTestId("save-organization-scan-schedule").click();
  await expect(page.getByTestId("organization-scan-schedule-schedule-2")).toContainText(
    "Tous les projets actuels",
  );
  expect(schedules.map((schedule) => schedule.all_projects)).toEqual([false, true]);
});
