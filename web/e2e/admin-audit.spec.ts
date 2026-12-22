import { expect, test, type Page } from "@playwright/test";

import { startE2eServer, type E2eServerContext } from "./helpers/server-harness";

let server: E2eServerContext;

test.beforeAll(async () => {
  server = await startE2eServer();
});

test.afterAll(async () => {
  await server?.stop();
});

async function loginToAudit(page: Page) {
  await page.goto(`${server.baseUrl}/admin/audit`);
  await page.getByTestId("login-email-input").fill(server.adminEmail);
  await page.getByTestId("login-password-input").fill(server.adminPassword);
  await page.getByTestId("login-submit-btn").click();
  await expect(page.getByTestId("admin-page")).toBeVisible();
}

test("audit pagination follows the URL and CSV is available as a download format", async ({
  page,
}) => {
  const endpoint = `${server.baseUrl}/api/v1/organizations/${server.orgSlug}/audit-logs`;
  const observedOffsets: number[] = [];

  await page.route(new RegExp(`${endpoint.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}\\?`), async (route) => {
    const url = new URL(route.request().url());
    const offset = Number(url.searchParams.get("offset") ?? 0);
    observedOffsets.push(offset);
    const items = Array.from({ length: Math.min(25, 51 - offset) }, (_, index) => ({
      id: `00000000-0000-4000-8000-${String(offset + index + 1).padStart(12, "0")}`,
      organization_id: server.orgSlug,
      actor_user_id: null,
      actor_label: "admin@acme.local",
      action: `project.updated.${offset + index}`,
      target_type: "project",
      target_id: null,
      metadata: {},
      created_at: "2026-12-21T20:00:00Z",
    }));
    await route.fulfill({ json: { items, total: 51 } });
  });

  await loginToAudit(page);
  await expect(page.getByTestId("audit-log-table").getByRole("row")).toHaveCount(26);
  await expect(page.getByTestId("audit-export-btn")).toHaveText(/Télécharger/);
  await expect(page.getByTestId("audit-export-format")).toHaveValue("json");

  const nextPage = page.waitForResponse(
    (response) =>
      response.url().startsWith(endpoint) &&
      new URL(response.url()).searchParams.get("offset") === "25",
  );
  await page.getByTestId("audit-next-page").click();
  await nextPage;
  await expect(page).toHaveURL(/audit_page=2/);
  await expect(page.getByTestId("audit-log-table")).toContainText("project.updated.25");
  expect(observedOffsets).toContain(25);

  await page.reload();
  await expect(page.getByTestId("audit-log-table")).toContainText("project.updated.25");

  await page.getByTestId("audit-export-format").selectOption("csv");
  const download = page.waitForEvent("download");
  await page.getByTestId("audit-export-btn").click();
  expect((await download).suggestedFilename()).toBe(`ephor-audit-logs-${server.orgSlug}.csv`);
});
