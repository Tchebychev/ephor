import { expect, test, type Page } from "@playwright/test";

import { startE2eServer, type E2eServerContext } from "./helpers/server-harness";

let server: E2eServerContext;

test.beforeAll(async () => {
  server = await startE2eServer();
});

test.afterAll(async () => {
  await server?.stop();
});

async function loginToSecurityGates(page: Page) {
  await page.goto(`${server.baseUrl}/admin/security-gates`);
  await page.getByTestId("login-email-input").fill(server.adminEmail);
  await page.getByTestId("login-password-input").fill(server.adminPassword);
  await page.getByTestId("login-submit-btn").click();
  await expect(page.getByTestId("admin-page")).toBeVisible();
}

test("organization Admin can create a named Security Gate and make it the default", async ({
  page,
}) => {
  await loginToSecurityGates(page);
  await expect(page.getByRole("heading", { name: "Default (HIGH)" })).toBeVisible();
  await expect(page.getByText("Conditions en OU", { exact: true })).toBeVisible();

  await page.getByTestId("open-security-gate-create").click();
  await expect(page.getByTestId("security-gate-editor-modal")).toBeVisible();
  await page.getByTestId("security-gate-name-input").fill("Production policy");
  await page.getByTestId("security-gate-condition-logic").selectOption("and");
  await page.getByTestId("add-security-gate-condition").click();
  const maximumCondition = page.getByTestId("security-gate-condition-1");
  await maximumCondition.getByLabel("Type").selectOption("maximum_alerts");
  await maximumCondition.getByLabel("Pilier").selectOption("secrets");
  await maximumCondition.getByTestId("security-gate-condition-severity-1").selectOption("medium");
  await maximumCondition.getByTestId("security-gate-condition-maximum-1").fill("0");

  const createResponse = page.waitForResponse(
    (response) =>
      response.url().endsWith("/security-gates") && response.request().method() === "POST",
  );
  await page.getByTestId("save-security-gate-btn").click();
  const created = await createResponse;
  expect(created.status()).toBe(201);
  const gate = (await created.json()) as { id: string; condition_logic: string };
  expect(gate.condition_logic).toBe("and");
  await expect(page.getByTestId(`security-gate-${gate.id}`)).toContainText("Production policy");
  await expect(page.getByTestId(`security-gate-${gate.id}`)).toContainText("Conditions en ET");

  await page.getByTestId("security-gate-default-select").selectOption(gate.id);
  const defaultResponse = page.waitForResponse(
    (response) =>
      response.url().endsWith("/security-gates/default") && response.request().method() === "PUT",
  );
  await page.getByTestId("save-security-gate-default-btn").click();
  expect((await defaultResponse).status()).toBe(200);
  await expect(page.getByTestId(`security-gate-${gate.id}`)).toContainText("Par défaut");

  await page.getByTestId(`edit-security-gate-${gate.id}`).click();
  await page.getByTestId("security-gate-name-input").fill("Production policy updated");
  await expect(page.getByTestId("security-gate-condition-logic")).toHaveValue("and");
  await page.getByTestId("security-gate-condition-maximum-1").fill("1");
  const updateResponse = page.waitForResponse(
    (response) =>
      response.url().endsWith(`/security-gates/${gate.id}`) &&
      response.request().method() === "PUT",
  );
  await page.getByTestId("save-security-gate-btn").click();
  const updated = await updateResponse;
  expect(updated.status()).toBe(200);
  expect((await updated.json()).condition_logic).toBe("and");
  await expect(page.getByTestId(`security-gate-${gate.id}`)).toContainText(
    "Production policy updated",
  );

  await page.getByTestId("open-security-gate-create").click();
  await page.getByTestId("security-gate-name-input").fill("Unused policy");
  const unusedCreate = page.waitForResponse(
    (response) =>
      response.url().endsWith("/security-gates") && response.request().method() === "POST",
  );
  await page.getByTestId("save-security-gate-btn").click();
  const unusedResponse = await unusedCreate;
  expect(unusedResponse.status()).toBe(201);
  const unusedGate = (await unusedResponse.json()) as { id: string };
  await page.getByTestId(`delete-security-gate-${unusedGate.id}`).click();
  const deleteResponse = page.waitForResponse(
    (response) =>
      response.url().endsWith(`/security-gates/${unusedGate.id}`) &&
      response.request().method() === "DELETE",
  );
  await page.getByTestId("confirm-dialog-confirm").click();
  expect((await deleteResponse).status()).toBe(204);
  await expect(page.getByTestId(`security-gate-${unusedGate.id}`)).toHaveCount(0);

  await page.goto(`${server.baseUrl}/admin/projects`);
  await expect(page.getByTestId("admin-page")).toBeVisible();
  await page.getByTestId(`edit-project-${server.projectSlug}`).click();
  await expect(page.getByTestId("project-editor-modal")).toBeVisible();
  await page.getByTestId("project-security-gate-select").selectOption(gate.id);
  const projectUpdate = page.waitForResponse(
    (response) =>
      response.url().endsWith(`/projects/${server.projectSlug}`) &&
      response.request().method() === "PATCH",
  );
  await page.getByTestId("save-project-btn").click();
  const updatedProject = await projectUpdate;
  expect(updatedProject.status()).toBe(200);
  expect((await updatedProject.json()).security_gate_id).toBe(gate.id);
});

test("organization Admin can combine AND and OR in nested Security Gate groups", async ({
  page,
}) => {
  await loginToSecurityGates(page);
  await page.getByTestId("open-security-gate-create").click();
  await page.getByTestId("security-gate-name-input").fill("Mixed policy");
  await page.getByTestId("add-security-gate-group-root").click();

  const nestedGroup = page.getByTestId("security-gate-expression-group-1");
  await nestedGroup.getByTestId("security-gate-condition-1").getByLabel("Pilier").selectOption("sca");
  await nestedGroup.getByTestId("add-security-gate-condition-1").click();
  const maximumCondition = nestedGroup.getByTestId("security-gate-condition-2");
  await maximumCondition.getByLabel("Type").selectOption("maximum_alerts");
  await maximumCondition.getByLabel("Pilier").selectOption("secrets");
  await maximumCondition.getByTestId("security-gate-condition-severity-2").selectOption("medium");
  await maximumCondition.getByTestId("security-gate-condition-maximum-2").fill("0");

  const createResponse = page.waitForResponse(
    (response) =>
      response.url().endsWith("/security-gates") && response.request().method() === "POST",
  );
  await page.getByTestId("save-security-gate-btn").click();
  const created = await createResponse;
  expect(created.status()).toBe(201);
  const gate = (await created.json()) as {
    id: string;
    expression: {
      operator: string;
      children: Array<{
        type: string;
        operator?: string;
        children?: unknown[];
      }>;
    };
  };
  expect(gate.expression.operator).toBe("or");
  const nested = gate.expression.children.find((child) => child.type === "group");
  expect(nested?.operator).toBe("and");
  expect(nested?.children).toHaveLength(2);
  const gateCard = page.getByTestId(`security-gate-${gate.id}`);
  await expect(gateCard.getByText("Conditions en OU", { exact: true })).toBeVisible();
  await expect(gateCard).toContainText("(SCA ≥ HIGH ET Secrets MEDIUM ≤ 0)");

  await page.getByTestId(`edit-security-gate-${gate.id}`).click();
  await expect(page.getByTestId("security-gate-group-operator-1")).toHaveValue("and");
  const updateResponse = page.waitForResponse(
    (response) =>
      response.url().endsWith(`/security-gates/${gate.id}`) &&
      response.request().method() === "PUT",
  );
  await page.getByTestId("save-security-gate-btn").click();
  const updated = await updateResponse;
  expect(updated.status()).toBe(200);
  expect((await updated.json()).expression).toEqual(gate.expression);
});

test("Security Gate editor fits supported viewport widths", async ({ page }) => {
  await loginToSecurityGates(page);
  await page.getByTestId("open-security-gate-create").click();
  await page.getByTestId("add-security-gate-group-root").click();
  await page
    .getByTestId("security-gate-expression-group-1")
    .getByTestId("add-security-gate-condition-1")
    .click();

  const dialog = page.getByTestId("security-gate-editor-modal");
  await expect(dialog).toBeVisible();
  for (const width of [320, 768, 1024, 1440]) {
    await page.setViewportSize({ width, height: 800 });
    const dimensions = await dialog.evaluate((element) => ({
      clientWidth: element.clientWidth,
      scrollWidth: element.scrollWidth,
      right: element.getBoundingClientRect().right,
    }));
    expect(dimensions.scrollWidth, `horizontal overflow at ${width}px`).toBeLessThanOrEqual(
      dimensions.clientWidth,
    );
    expect(dimensions.right, `dialog exceeds viewport at ${width}px`).toBeLessThanOrEqual(width);
  }
});
