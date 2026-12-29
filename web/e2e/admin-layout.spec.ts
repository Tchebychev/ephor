import { expect, test } from "@playwright/test";

import { startE2eServer, type E2eServerContext } from "./helpers/server-harness";

let server: E2eServerContext;

test.beforeAll(async () => {
  server = await startE2eServer();
});

test.afterAll(async () => {
  await server?.stop();
});

test("admin creation actions share their section headers and technical taglines are omitted", async ({
  page,
}) => {
  await page.goto(`${server.baseUrl}/admin/tokens`);
  await page.getByTestId("login-email-input").fill(server.adminEmail);
  await page.getByTestId("login-password-input").fill(server.adminPassword);
  await page.getByTestId("login-submit-btn").click();
  await expect(page.getByTestId("admin-page")).toBeVisible();

  const tokensCard = page.getByTestId("tokens-table-card");
  await expect(tokensCard.getByTestId("open-token-create-modal")).toBeVisible();
  await expect(tokensCard.getByTestId("toggle-revoked-tokens")).toBeVisible();

  await page.getByTestId("admin-nav-webhooks").click();
  const webhooksCard = page.getByTestId("webhooks-table-card");
  await expect(webhooksCard.getByTestId("open-webhook-editor")).toBeVisible();

  await page.getByTestId("admin-nav-github").click();
  await expect(page.getByTestId("scm-integration-workspace-github")).toBeVisible();
  await expect(page.getByTestId("github-section-header")).toContainText(
    "Intégrations privées",
  );
  await expect(page.getByTestId("open-github-editor")).toBeVisible();
  await expect(page.getByTestId("gh-installations-list")).toContainText(
    "Aucune intégration configurée",
  );

  await page.getByTestId("admin-nav-gitlab").click();
  await expect(page.getByTestId("scm-integration-workspace-gitlab")).toBeVisible();
  await expect(page.getByTestId("gitlab-section-header")).toContainText(
    "Intégrations privées",
  );
  await expect(page.getByTestId("open-gitlab-editor")).toBeVisible();

  await page.getByTestId("admin-nav-ldap").click();
  await expect(
    page.getByText("100% pure-Rust · `rustls` · Échappement RFC 4515 · Zéro auto-fusion par email"),
  ).toHaveCount(0);

  await page.getByTestId("admin-nav-sso").click();
  await expect(
    page.getByText(
      "Identité ancrée sur (provider_id, sub) immuable — aucune auto-fusion email silencieuse.",
    ),
  ).toHaveCount(0);
});
