import { generateKeyPairSync, randomBytes } from "node:crypto";
import assert from "node:assert/strict";
import { expect, test, type Page } from "@playwright/test";

import {
  createE2eProject,
  startE2eServer,
  type E2eServerContext,
} from "./helpers/server-harness";

let server: E2eServerContext;

test.beforeAll(async () => {
  server = await startE2eServer();
});

test.afterAll(async () => {
  await server?.stop();
});

async function loginToAdmin(page: Page, tab: string) {
  await page.goto(`${server.baseUrl}/admin/${tab}`);
  await page.getByTestId("login-email-input").fill(server.adminEmail);
  await page.getByTestId("login-password-input").fill(server.adminPassword);
  await page.getByTestId("login-submit-btn").click();
  await expect(page.getByTestId("admin-page")).toBeVisible();
  if (tab === "github" || tab === "gitlab") {
    await page.getByTestId(`scm-source-mode-private-${tab}`).click();
  }
}

test("admin list pages use list-and-detail views by default", async ({ page }) => {
  await loginToAdmin(page, "github");

  for (const tab of ["github", "gitlab", "sso", "ldap", "tokens", "webhooks"]) {
    await page.goto(`${server.baseUrl}/admin/${tab}`);
    await expect(page.getByTestId("admin-page")).toBeVisible();
    if (tab === "github" || tab === "gitlab") {
      await page.getByTestId(`scm-source-mode-private-${tab}`).click();
    }
    await expect(page.getByTestId("admin-list-with-details")).toBeVisible();
    await expect(page.getByTestId("admin-list-prototype-switcher")).toHaveCount(0);
  }
});

/**
 * Intercepts POST/PUT saves to verify that the browser sends `verify_connection: true`,
 * then forwards the real request to `ephor-server` with `verify_connection: false` so
 * Postgres persistence, secret encryption, and edit/delete flows run without external
 * internet dependencies.
 */
async function forwardVerifiedSavesToRealServer(page: Page, urlPattern: RegExp) {
  await page.route(urlPattern, async (route) => {
    const req = route.request();
    const method = req.method();
    if (method !== "POST" && method !== "PUT") {
      await route.continue();
      return;
    }
    if (req.url().endsWith("/test")) {
      await route.continue();
      return;
    }
    const payload = req.postDataJSON() as Record<string, unknown>;
    expect(payload.verify_connection).toBe(true);
    const response = await route.fetch({
      postData: JSON.stringify({ ...payload, verify_connection: false }),
    });
    await route.fulfill({ response });
  });
}

test("GitLab configuration verifies before saving, preserves stored token on edit, and shows scheduled health", async ({
  page,
}) => {
  await page.route(/\/integrations\/gitlab\/[^/]+\/projects\?/, (route) =>
    route.fulfill({ json: [] }),
  );
  let healthRows: Array<Record<string, unknown>> = [];
  await page.route(/\/integrations\/health$/, (route) => route.fulfill({ json: healthRows }));
  const endpoint = `${server.baseUrl}/api/v1/organizations/${server.orgSlug}/integrations/gitlab`;
  let creations = 0;
  page.on("request", (request) => {
    if (request.url() === endpoint && request.method() === "POST") creations++;
  });

  await loginToAdmin(page, "gitlab");
  await expect(page.getByTestId("admin-list-with-details")).toBeVisible();
  await expect(page.getByTestId("admin-list-prototype-switcher")).toHaveCount(0);
  await expect(page.getByTestId("open-gitlab-editor")).toHaveText(
    "Configurer une intégration GitLab",
  );
  await expect(page.getByTestId("open-gitlab-editor").locator("svg.lucide-plus")).toHaveCount(1);
  await page.getByTestId("open-gitlab-editor").click();
  const form = page.getByTestId("gitlab-connection-form-card");
  const name = form.getByRole("textbox", { name: "Nom d’affichage" });
  const baseUrl = form.getByLabel("URL de base GitLab", { exact: true });
  const token = form.getByLabel("Jeton du bot", { exact: true });
  const next = form.getByRole("button", { name: "Continuer" });
  const back = form.getByRole("button", { name: "Retour" });

  await expect(form.getByRole("heading", { name: "Identifier l’instance" })).toBeVisible();
  await expect(page.getByTestId("gitlab-editor-modal")).toBeVisible();
  await expect(baseUrl).toBeVisible();
  await expect(token).toHaveCount(0);
  await next.click();
  await expect(name).toBeFocused();
  await name.fill("   ");
  await next.click();
  await expect(name).toBeFocused();

  await name.fill("GitLab configuration test");
  await baseUrl.fill("https://gitlab.invalid");
  await name.press("Enter");
  await expect(form.getByRole("heading", { name: "Configurer l’accès" })).toBeFocused();
  await expect(form).toContainText("Scope requis : api");
  await expect(form).toContainText("Developer");
  const serverScanToggle = form.getByTestId("gitlab-server-scan-toggle");
  await expect(serverScanToggle).not.toBeChecked();
  await serverScanToggle.check();
  await expect(form).toContainText("api + read_repository");
  const serverScanLabel = serverScanToggle.locator("xpath=..");
  const serverScanCopy = serverScanLabel.locator(".cc-wizard-check-copy");
  const repositoryScope = serverScanCopy.locator("code");
  await expect(serverScanCopy).toContainText("read_repository");
  await expect(repositoryScope).toHaveCSS("white-space", "nowrap");
  await page.setViewportSize({ width: 320, height: 640 });
  expect(await repositoryScope.evaluate((element) => element.getClientRects().length)).toBe(1);
  await page.setViewportSize({ width: 1440, height: 900 });
  await expect(name).toHaveCount(0);
  await next.click();
  await expect(token).toBeFocused();
  const draftToken = randomBytes(16).toString("hex");
  await token.fill(draftToken);
  await back.click();
  await expect(name).toHaveValue("GitLab configuration test");
  await next.click();
  await expect(token).toHaveValue(draftToken);
  await next.click();
  await expect(form.getByRole("heading", { name: "Configurer la CI" })).toBeFocused();
  await expect(token).toHaveCount(0);
  expect(creations).toBe(0);

  // Real pre-save verification failure returns 422 and keeps draft + 0 rows persisted.
  const saveBtn = form.getByRole("button", { name: "Enregistrer", exact: true });
  const rejected = page.waitForResponse(
    (response) => response.url() === endpoint && response.request().method() === "POST",
  );
  await saveBtn.click();
  const rejectedResp = await rejected;
  expect(rejectedResp.status()).toBe(422);
  expect(rejectedResp.request().postDataJSON()).toMatchObject({ verify_connection: true });
  await expect(form.getByRole("alert")).toBeVisible();
  await expect(page.getByTestId("gitlab-connections-list")).toContainText("(0)");

  // Verified save creates the row and marks the card as Connecté.
  await forwardVerifiedSavesToRealServer(page, /\/integrations\/gitlab(\/[^/]+)?$/);
  const created = page.waitForResponse(
    (response) => response.url() === endpoint && response.request().method() === "POST",
  );
  await saveBtn.click();
  const createdResp = await created;
  expect(createdResp.status()).toBe(201);
  const createdBody = (await createdResp.json()) as { id: string; server_scan_enabled: boolean };
  expect(createdBody.server_scan_enabled).toBe(true);
  await expect(page.getByTestId("gitlab-editor-modal")).toBeHidden();
  await expect(page.getByTestId(`gitlab-conn-select-${createdBody.id}`)).toHaveAttribute(
    "aria-pressed",
    "true",
  );
  await expect(page.getByTestId(`gitlab-conn-${createdBody.id}`)).toBeVisible();
  await expect(page.getByTestId(`open-connection-projects-${createdBody.id}`)).toHaveClass(
    "cc-btn",
  );
  await expect(page.getByTestId(`gitlab-health-${createdBody.id}`)).toContainText("En attente");
  await expect(page.getByTestId(`gitlab-server-scan-badge-${createdBody.id}`)).toContainText(
    "Analyse serveur active",
  );

  healthRows = [
    {
      provider: "gitlab",
      integration_id: createdBody.id,
      name: "GitLab configuration test",
      status: "failing",
      last_checked_at: new Date().toISOString(),
      last_success_at: null,
      consecutive_failures: 2,
    },
  ];
  await page.reload();
  await expect(page.getByTestId("admin-page")).toBeVisible();
  await page.getByTestId("scm-source-mode-private-gitlab").click();
  await expect(page.getByTestId(`gitlab-health-${createdBody.id}`)).toContainText("En échec");
  await expect(page.getByTestId(`gitlab-health-${createdBody.id}`)).toContainText(
    "Succès : Jamais",
  );
  await expect(
    page.getByTestId(`gitlab-health-${createdBody.id}`).locator(".cc-integration-health-meta span"),
  ).toHaveCount(2);
  const healthDetails = page.getByTestId(`gitlab-conn-${createdBody.id}`).locator("dl");
  await expect(healthDetails).toContainText("Dernier succès");
  await expect(healthDetails).toContainText("Jamais");

  // Edit preserves the stored token while still sending verify_connection: true.
  await page.getByRole("button", { name: "Modifier", exact: true }).click();
  await expect(page.getByTestId("gitlab-editor-modal")).toBeVisible();
  await expect(name).toHaveValue("GitLab configuration test");
  await name.fill("GitLab configuration updated");
  await next.click();
  await expect(token).toHaveValue("");
  await next.click();

  const updated = page.waitForResponse(
    (response) =>
      response.url().startsWith(`${endpoint}/`) &&
      !response.url().endsWith("/test") &&
      response.request().method() === "PUT",
  );
  await saveBtn.click();
  const response = await updated;
  expect(response.ok()).toBe(true);
  expect(response.request().postDataJSON()).not.toHaveProperty("access_token");
  await expect(
    page.getByRole("heading", { name: "GitLab configuration updated", exact: true }),
  ).toBeVisible();
});

test("GitHub configuration verifies before saving, keeps the draft on failure, and shows scheduled health", async ({
  page,
}) => {
  await page.route(/\/integrations\/github\/[^/]+\/repositories$/, (route) =>
    route.fulfill({ json: [] }),
  );
  await page.route(/\/integrations\/health$/, (route) => route.fulfill({ json: [] }));
  const endpoint = `${server.baseUrl}/api/v1/organizations/${server.orgSlug}/integrations/github`;

  await loginToAdmin(page, "github");
  await expect(page.getByTestId("open-github-editor")).toHaveText(
    "Configurer une intégration GitHub",
  );
  await expect(page.getByTestId("open-github-editor").locator("svg.lucide-plus")).toHaveCount(1);
  await page.getByTestId("open-github-editor").click();
  const wizard = page.getByRole("form", { name: "Configurer une intégration GitHub" });
  await expect(wizard).toBeVisible();
  const next = wizard.getByRole("button", { name: "Continuer" });
  const back = wizard.getByRole("button", { name: "Retour" });
  const submit = wizard.getByRole("button", { name: "Enregistrer", exact: true });
  await wizard.getByTestId("gh-api-base-url-input").fill("https://github.invalid");
  await next.click();

  const appId = wizard.getByLabel("App ID", { exact: true });
  await appId.fill("0");
  await wizard.getByLabel("Installation ID").fill("62840");
  await next.click();
  await expect(appId).toBeFocused();
  await appId.fill("4102");
  await next.click();
  const privateKey = wizard.getByLabel("Clé privée RSA (PEM)", { exact: true });
  await expect(privateKey).toBeFocused();
  await privateKey.fill("Invalid test PEM");
  await next.click();

  const rejectedPem = page.waitForResponse(
    (response) => response.url() === endpoint && response.request().method() === "POST",
  );
  await submit.click();
  expect((await rejectedPem).status()).toBe(400);
  await expect(wizard.getByRole("alert")).toBeVisible();
  await back.click();
  await expect(appId).toHaveValue("4102");
  await expect(privateKey).toHaveValue("Invalid test PEM");

  const { privateKey: testKey } = generateKeyPairSync("rsa", {
    modulusLength: 2048,
    privateKeyEncoding: { type: "pkcs1", format: "pem" },
    publicKeyEncoding: { type: "spki", format: "pem" },
  });
  await privateKey.fill(testKey);
  const ghServerScanToggle = wizard.getByTestId("gh-server-scan-toggle");
  await expect(ghServerScanToggle).not.toBeChecked();
  await ghServerScanToggle.check();
  await expect(wizard).toContainText("contents:read");
  await next.click();

  // Valid PEM against unreachable GitHub API fails pre-save verification with 422.
  const rejectedConn = page.waitForResponse(
    (response) => response.url() === endpoint && response.request().method() === "POST",
  );
  await submit.click();
  const rejectedConnResp = await rejectedConn;
  expect(rejectedConnResp.status()).toBe(422);
  expect(rejectedConnResp.request().postDataJSON()).toMatchObject({ verify_connection: true });
  await expect(wizard.getByRole("alert")).toBeVisible();

  await forwardVerifiedSavesToRealServer(page, /\/integrations\/github(\/[^/]+)?$/);
  const saved = page.waitForResponse(
    (response) => response.url() === endpoint && response.request().method() === "POST",
  );
  await submit.click();
  const savedResp = await saved;
  expect(savedResp.status()).toBe(201);
  const savedBody = (await savedResp.json()) as { id: string; server_scan_enabled: boolean };
  expect(savedBody.server_scan_enabled).toBe(true);
  await expect(page.getByTestId("github-editor-modal")).toBeHidden();
  await expect(page.getByRole("heading", { name: "GitHub App", exact: true })).toBeVisible();
  await expect(page.getByTestId(`open-github-projects-${savedBody.id}`)).toHaveClass("cc-btn");
  await expect(page.getByTestId(`github-health-${savedBody.id}`)).toContainText("En attente");
  await expect(page.getByTestId(`gh-test-btn-${savedBody.id}`)).toHaveCount(0);
  await expect(page.getByTestId(`gh-server-scan-badge-${savedBody.id}`)).toContainText(
    "Analyse serveur active",
  );
  await expect(page.getByRole("button", { name: /^Supprimer / })).toHaveText("Supprimé");
});

test("OIDC settings verify before saving, validate public JWKS and mappings, and open editors in dialogs", async ({
  page,
}) => {
  const endpoint = `${server.baseUrl}/api/v1/organizations/${server.orgSlug}/auth/oidc`;
  await page.route(/\/integrations\/health$/, (route) => route.fulfill({ json: [] }));
  await loginToAdmin(page, "sso");
  await page.getByTestId("open-oidc-editor").click();
  await expect(page.getByTestId("oidc-editor-modal")).toBeVisible();
  const wizard = page.getByTestId("oidc-provider-form");
  const next = wizard.getByRole("button", { name: "Continuer" });
  const submit = wizard.getByRole("button", { name: "Enregistrer", exact: true });
  const enabled = wizard.getByTestId("oidc-enabled-checkbox");
  const clientId = wizard.getByTestId("oidc-client-id-input");
  const secret = wizard.getByTestId("oidc-client-secret-input");

  await expect(wizard.getByRole("heading", { name: "Identifier le fournisseur" })).toBeVisible();
  await expect(clientId).toHaveCount(0);
  await wizard.getByTestId("oidc-display-name-input").fill("Test OIDC provider");
  await expect(wizard.getByTestId("oidc-slug-input")).toHaveCount(0);
  await wizard.getByTestId("oidc-issuer-input").fill("https://idp.invalid/realms/ephor");
  await next.click();
  await next.click();
  await expect(clientId).toBeFocused();
  await clientId.fill("test-console");
  await secret.fill(randomBytes(16).toString("hex"));
  await next.click();
  await expect(secret).toHaveCount(0);
  await enabled.uncheck();

  const offline = wizard.getByTestId("oidc-offline-jwks-toggle");
  const jwks = wizard.getByTestId("oidc-pinned-jwks-textarea");
  await offline.check();
  await submit.click();
  await expect(jwks).toBeFocused();
  await jwks.fill('{"keys":[{"kty":"oct","k":"test-only"}]}');
  await submit.click();
  await expect(wizard.getByRole("alert")).toContainText("seules les clés publiques");
  await offline.uncheck();
  await expect(jwks).toHaveCount(0);

  await wizard.getByTestId("oidc-add-mapping-btn").click();
  const row = wizard.getByTestId("oidc-mapping-row-0");
  await row.getByLabel("Groupe IdP").fill("test-engineering");
  await submit.click();
  await expect(wizard.getByRole("alert")).toContainText("doit cibler");
  await row.getByLabel("Rôle dans l’organisation").selectOption("developer");

  // Unreachable issuer fails pre-save verification with 422.
  const rejected = page.waitForResponse(
    (response) => response.url() === endpoint && response.request().method() === "POST",
  );
  await submit.click();
  const rejectedResp = await rejected;
  expect(rejectedResp.status()).toBe(422);
  expect(rejectedResp.request().postDataJSON()).toMatchObject({ verify_connection: true });
  await expect(wizard.getByRole("alert")).toBeVisible();

  await forwardVerifiedSavesToRealServer(page, /\/auth\/oidc(\/[^/]+)?$/);
  const created = page.waitForResponse(
    (response) => response.url() === endpoint && response.request().method() === "POST",
  );
  await submit.click();
  const response = await created;
  expect(response.status()).toBe(201);
  expect(response.request().postDataJSON()).toMatchObject({ slug: "test-oidc-provider" });
  expect(await response.json()).toMatchObject({
    has_client_secret: true,
    pinned_jwks_enabled: false,
    group_mappings: [{ idp_group: "test-engineering", org_role: "developer" }],
  });

  await expect(page.getByTestId("oidc-editor-modal")).toBeHidden();
  const savedProvider = page.getByTestId("oidc-provider-row-test-oidc-provider");
  await expect(savedProvider).toBeVisible();
  await expect(page.getByTestId("oidc-test-test-oidc-provider")).toHaveCount(0);
  const copyCallbackButton = savedProvider.getByTestId("oidc-copy-callback-test-oidc-provider");
  const editProviderButton = savedProvider.getByTestId("oidc-edit-test-oidc-provider");
  const [copyButtonHeight, editButtonHeight] = await Promise.all([
    copyCallbackButton.evaluate((element) => element.getBoundingClientRect().height),
    editProviderButton.evaluate((element) => element.getBoundingClientRect().height),
  ]);
  expect(copyButtonHeight).toBe(editButtonHeight);

  await page.getByTestId("oidc-edit-test-oidc-provider").click();
  await expect(page.getByTestId("oidc-editor-modal")).toBeVisible();
  await expect(wizard.getByRole("heading", { name: "Identifier le fournisseur" })).toBeFocused();
  await expect(wizard.getByTestId("oidc-slug-input")).toHaveCount(0);
  await next.click();
  await expect(secret).toHaveValue("");
  await wizard.getByRole("checkbox", { name: "Supprimer le secret client stocké" }).check();
  await expect(secret).toBeDisabled();
  await next.click();
  await expect(row.getByLabel("Groupe IdP")).toHaveValue("test-engineering");
  const updated = page.waitForResponse((res) =>
    res.url() === `${endpoint}/test-oidc-provider` && res.request().method() === "PUT",
  );
  await submit.click();
  expect(await (await updated).json()).toMatchObject({ has_client_secret: false });
});

test("LDAP editor dialog stays in the viewport and keeps its step guide accessible", async ({
  page,
}) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  await loginToAdmin(page, "ldap");
  await page.getByTestId("open-ldap-editor").click();
  const modal = page.getByTestId("ldap-editor-modal");
  const wizard = page.getByTestId("ldap-provider-form");
  const steps = wizard.getByRole("list", { name: "Étapes de configuration" });
  const help = page.getByText("À cette étape", { exact: true });
  const name = wizard.getByTestId("ldap-display-name-input");
  const url = wizard.getByTestId("ldap-url-input");
  await expect(modal).toBeVisible();
  await expect(name).toBeVisible();

  async function measureLayout() {
    const [dialog, card, progress, guide, firstField, secondField] = await Promise.all([
      modal.boundingBox(), wizard.boundingBox(), steps.boundingBox(),
      help.boundingBox(), name.boundingBox(), url.boundingBox(),
    ]);
    const viewport = page.viewportSize();
    assert(dialog && card && progress && guide && firstField && secondField && viewport);
    expect(dialog.x).toBeGreaterThanOrEqual(0);
    expect(dialog.x + dialog.width).toBeLessThanOrEqual(viewport.width);
    expect(card.width).toBeLessThanOrEqual(dialog.width);
    return { progress, guide, firstField, secondField };
  }

  const desktop = await measureLayout();
  expect(desktop.progress.x + desktop.progress.width).toBeLessThan(desktop.firstField.x);
  expect(desktop.guide.x).toBeLessThan(desktop.firstField.x);
  expect(Math.abs(desktop.firstField.y - desktop.secondField.y)).toBeLessThanOrEqual(1);

  await page.setViewportSize({ width: 320, height: 640 });
  const mobile = await measureLayout();
  expect(mobile.guide.y + mobile.guide.height).toBeLessThan(mobile.firstField.y);
  expect(mobile.firstField.y + mobile.firstField.height).toBeLessThan(mobile.secondField.y);
  expect(mobile.firstField.x + mobile.firstField.width).toBeLessThanOrEqual(320);
});

test("LDAP verifies before saving, requires a bind password on create, and edits in a dialog", async ({
  page,
}) => {
  const endpoint = `${server.baseUrl}/api/v1/organizations/${server.orgSlug}/auth/ldap`;
  await page.route(/\/integrations\/health$/, (route) => route.fulfill({ json: [] }));
  await loginToAdmin(page, "ldap");
  await page.getByTestId("open-ldap-editor").click();
  await expect(page.getByTestId("ldap-editor-modal")).toBeVisible();
  const wizard = page.getByTestId("ldap-provider-form");
  const next = wizard.getByRole("button", { name: "Continuer" });
  const submit = wizard.getByRole("button", { name: "Enregistrer", exact: true });
  const password = wizard.getByTestId("ldap-bind-password-input");
  const tls = wizard.getByTestId("ldap-tls-mode-select");
  const name = wizard.getByTestId("ldap-display-name-input");

  await expect(wizard.getByRole("heading", { name: "Configurer la connexion LDAP" })).toBeVisible();
  await name.fill("Test LDAP directory");
  await expect(wizard.getByTestId("ldap-slug-input")).toHaveCount(0);
  await wizard.getByTestId("ldap-url-input").fill("ldaps://127.0.0.1:1");
  await tls.selectOption("insecure_dev_only");
  await expect(wizard.getByRole("alert")).toContainText("en clair");
  await tls.selectOption("ldaps");
  await next.click();
  await wizard.getByTestId("ldap-bind-dn-input").fill("cn=ephor,dc=example,dc=com");
  await wizard.getByTestId("ldap-user-base-dn-input").fill("ou=people,dc=example,dc=com");
  await next.click();
  await expect(password).toBeFocused();
  await password.fill(randomBytes(16).toString("hex"));
  await next.click();
  await expect(password).toHaveCount(0);

  // Unreachable LDAPS host fails pre-save verification with 422.
  const rejected = page.waitForResponse(
    (response) => response.url() === endpoint && response.request().method() === "POST",
  );
  await submit.click();
  const rejectedResp = await rejected;
  expect(rejectedResp.status()).toBe(422);
  expect(rejectedResp.request().postDataJSON()).toMatchObject({ verify_connection: true });
  await expect(wizard.getByRole("alert")).toBeVisible();

  await forwardVerifiedSavesToRealServer(page, /\/auth\/ldap(\/[^/]+)?$/);
  const created = page.waitForResponse(
    (response) => response.url() === endpoint && response.request().method() === "POST",
  );
  await submit.click();
  const createdResponse = await created;
  expect(createdResponse.status()).toBe(201);
  expect(createdResponse.request().postDataJSON()).toMatchObject({
    slug: "test-ldap-directory",
    display_name: "Test LDAP directory",
  });
  const createdBody = (await createdResponse.json()) as { id: string };

  await expect(page.getByTestId("ldap-editor-modal")).toBeHidden();
  const confirmation = page.getByTestId("ldap-save-feedback");
  await expect(confirmation).toBeVisible();
  await expect(page.getByTestId(`ldap-health-${createdBody.id}`)).toContainText("En attente");
  await expect(page.getByTestId("ldap-test-btn-test-ldap-directory")).toHaveCount(0);

  await page.getByTestId("ldap-edit-btn-test-ldap-directory").click();
  await expect(page.getByTestId("ldap-editor-modal")).toBeVisible();
  await expect(wizard.getByRole("heading", { name: "Configurer la connexion LDAP" })).toBeFocused();
  await expect(name).toHaveValue("Test LDAP directory");
  await next.click();
  await expect(password).toHaveValue("");
  await next.click();
  await expect(submit).toBeVisible();
  await wizard.getByRole("button", { name: "Annuler" }).click();
  await expect(page.getByTestId("ldap-editor-modal")).toBeHidden();
  await page.getByTestId("open-ldap-editor").click();
  await expect(wizard.getByTestId("ldap-slug-input")).toHaveCount(0);
});

test("Webhook setup requires a subscription before showing the one-time signing secret", async ({
  page,
}) => {
  const endpoint = `${server.baseUrl}/api/v1/organizations/${server.orgSlug}/webhooks`;
  let creations = 0;
  page.on("request", (request) => {
    if (request.url() === endpoint && request.method() === "POST") creations++;
  });

  await loginToAdmin(page, "webhooks");
  await page.getByTestId("open-webhook-editor").click();
  await expect(page.getByTestId("webhook-editor-modal")).toBeVisible();
  const wizard = page.getByRole("form", { name: "Nouveau webhook sortant" });
  const name = wizard.getByLabel("Nom du webhook");
  const target = wizard.getByLabel("URL de destination");
  const events = wizard.getByRole("checkbox");
  const submit = wizard.getByTestId("create-webhook-btn");

  await expect(wizard.getByRole("heading", { name: "Définir la destination" })).toBeVisible();
  await expect(events).toHaveCount(0);
  await name.fill("Test notification destination");
  await target.fill("https://hooks.example.com/ephor");
  await target.press("Enter");
  await expect(wizard.getByRole("heading", { name: "Choisir les événements" })).toBeFocused();
  for (const event of await events.all()) {
    await event.uncheck();
  }
  await submit.click();
  await expect(wizard.getByRole("alert")).toContainText("au moins un événement");
  await expect(wizard.getByRole("checkbox", { name: "scan.completed" })).toBeFocused();
  expect(creations).toBe(0);

  await wizard.getByRole("checkbox", { name: "alert.triaged" }).check();
  const saved = page.waitForResponse((response) =>
    response.url() === endpoint && response.request().method() === "POST",
  );
  await submit.click();
  const response = await saved;
  expect(response.status()).toBe(201);
  expect(response.request().postDataJSON()).toMatchObject({ subscribed_events: ["alert.triaged"] });
  const createdBody = (await response.json()) as { webhook: { id: string } };
  await expect(page.getByTestId(`webhook-health-${createdBody.webhook.id}`)).toContainText(
    "En attente",
  );
  await expect(page.getByTestId("webhook-editor-modal")).toBeHidden();
  const banner = page.getByTestId("one-time-webhook-secret-banner");
  await expect(banner).toBeVisible();
  await expect(banner.getByRole("heading")).toBeFocused();
  await banner.getByTestId("dismiss-webhook-secret-banner").click();
  await expect(banner).toHaveCount(0);
  await page.reload();
  await expect(page.getByTestId("webhooks-table-card")).toContainText("Test notification destination");
  await expect(banner).toHaveCount(0);
});

test("API token wizard filters 1000 projects with virtualization and scopes permissions on project tokens", async ({
  page,
}) => {
  const projectsUrl = `${server.baseUrl}/api/v1/organizations/${server.orgSlug}/projects`;
  await page.route(projectsUrl, async (route) => {
    const response = await route.fetch();
    const realProjects = (await response.json()) as Array<Record<string, unknown>>;
    const template = realProjects[0];
    const synthetic = Array.from({ length: 999 }, (_, idx) => {
      const n = String(idx + 1).padStart(4, "0");
      return {
        ...template,
        id: `00000000-0000-4000-8000-00000000${n}`,
        slug: `service-${n}`,
        name: `Service ${n}`,
        subpath: idx % 5 === 0 ? `packages/svc-${n}` : null,
      };
    });
    await route.fulfill({ response, json: [...realProjects, ...synthetic] });
  });

  const tokensEndpoint = `${server.baseUrl}/api/v1/organizations/${server.orgSlug}/tokens`;
  let creations = 0;
  page.on("request", (request) => {
    if (request.url() === tokensEndpoint && request.method() === "POST") creations++;
  });

  await loginToAdmin(page, "tokens");
  await page.getByTestId("open-token-create-modal").click();
  await expect(page.getByTestId("token-create-modal")).toBeVisible();
  const wizard = page.getByTestId("token-create-wizard");
  const table = page.getByTestId("tokens-table-card");
  await expect(wizard.getByRole("heading", { name: "Choisir le périmètre du jeton" })).toBeVisible();

  // The dialog stays within the viewport and keeps wizard navigation beside its fields.
  const [modalBox, wizardBox, stepsBox, nameBox] = await Promise.all([
    page.getByTestId("token-create-modal").boundingBox(),
    wizard.boundingBox(),
    wizard.getByRole("list", { name: "Étapes de configuration" }).boundingBox(),
    wizard.getByTestId("token-name-input").boundingBox(),
  ]);
  const viewport = page.viewportSize();
  assert(modalBox && wizardBox && stepsBox && nameBox && viewport);
  expect(modalBox.x).toBeGreaterThanOrEqual(0);
  expect(modalBox.x + modalBox.width).toBeLessThanOrEqual(viewport.width);
  expect(wizardBox.width).toBeLessThanOrEqual(modalBox.width);
  expect(stepsBox.x + stepsBox.width).toBeLessThan(nameBox.x);

  // Scopes appear in order: Organisation -> Projet -> Personnel.
  const scopeValues = await wizard
    .getByTestId("token-scope-group")
    .locator('input[type="radio"]')
    .evaluateAll((inputs) => inputs.map((el) => (el as HTMLInputElement).value));
  expect(scopeValues).toEqual(["organization", "project", "user"]);

  // Organisation scope is default for Admin; switching to Project reveals the virtualized 1,000-project picker.
  await expect(wizard.getByTestId("token-scope-organization")).toBeChecked();
  await expect(wizard.getByTestId("token-project-picker")).toHaveCount(0);
  await wizard.getByTestId("token-name-input").fill("ci-payments-alerts");
  await wizard.getByTestId("token-scope-project").check();
  const search = wizard.getByTestId("token-project-search-input");
  const listbox = wizard.getByTestId("token-project-listbox");
  await expect(wizard.getByTestId("token-project-count")).toContainText(/1[\s\u00a0\u202f]000/);
  expect(await listbox.getByRole("option").count()).toBeLessThan(40);

  // Advancing without picking a project is blocked and focuses search input.
  await wizard.getByRole("button", { name: "Continuer" }).click();
  await expect(wizard.getByRole("alert")).toContainText("projet");
  await expect(search).toBeFocused();
  expect(creations).toBe(0);

  // Filter finds payments-api; selection persists when changing filter text.
  await search.fill("payments");
  await listbox.getByTestId(`token-project-option-${server.projectSlug}`).click();
  await expect(wizard.getByTestId("token-selected-project")).toContainText(server.projectSlug);
  await search.fill("service-0999");
  await expect(listbox.getByTestId("token-project-option-service-0999")).toBeVisible();
  await expect(wizard.getByTestId("token-selected-project")).toContainText(server.projectSlug);

  await wizard.getByRole("button", { name: "Continuer" }).click();
  await expect(wizard.getByRole("heading", { name: "Définir les permissions et l’expiration" })).toBeFocused();

  // Unchecking all permissions blocks creation.
  const submit = wizard.getByTestId("create-token-btn");
  for (const box of await wizard.getByRole("checkbox").all()) {
    await box.uncheck();
  }
  await submit.click();
  await expect(wizard.getByRole("alert")).toContainText("au moins une permission");
  expect(creations).toBe(0);

  // Select ONLY alerts:read -> generates ephor_proj_ token verified against live API.
  await wizard.getByTestId("token-perm-alerts:read").check();
  const created = page.waitForResponse((res) =>
    res.url() === tokensEndpoint && res.request().method() === "POST",
  );
  await submit.click();
  const res = await created;
  expect(res.status()).toBe(201);
  expect(res.request().postDataJSON()).toMatchObject({
    name: "ci-payments-alerts",
    scope: "project",
    project_slug: server.projectSlug,
    permissions: ["alerts:read"],
  });

  const banner = page.getByTestId("one-time-token-banner");
  await expect(banner).toBeVisible();
  await expect(banner.getByRole("heading")).toBeFocused();
  const rawToken = (await page.getByTestId("one-time-raw-token").innerText()).trim();
  expect(rawToken.startsWith("ephor_proj_")).toBe(true);

  const alertsOk = await page.request.get(
    `${server.baseUrl}/api/v1/projects/${server.orgSlug}/${server.projectSlug}/alerts`,
    { headers: { Authorization: `Bearer ${rawToken}` } },
  );
  expect(alertsOk.status()).toBe(200);

  const scanDenied = await page.request.post(
    `${server.baseUrl}/api/v1/projects/${server.orgSlug}/${server.projectSlug}/scans`,
    {
      headers: { Authorization: `Bearer ${rawToken}` },
      data: { context: { commit_sha: "abc1234" }, report: {} },
    },
  );
  expect(scanDenied.status()).toBe(403);

  await banner.getByTestId("dismiss-token-banner").click();
  await expect(banner).toHaveCount(0);
  await expect(table).toContainText("ci-payments-alerts");
  await expect(table).toContainText("Lecture alertes");
});

test("Developer can create, use, and revoke a personal token scoped to their own permissions", async ({
  page,
}) => {
  await page.goto(`${server.baseUrl}/admin/tokens`);
  await page.getByTestId("login-email-input").fill(server.devEmail);
  await page.getByTestId("login-password-input").fill(server.devPassword);
  await page.getByTestId("login-submit-btn").click();
  await expect(page.getByTestId("admin-page")).toBeVisible();

  await expect(page.getByTestId("admin-nav-tokens")).toBeVisible();
  await expect(page.getByTestId("admin-nav-organizations")).toHaveCount(0);
  await expect(page.getByTestId("admin-nav-audit")).toHaveCount(0);

  await page.getByTestId("open-token-create-modal").click();
  await expect(page.getByTestId("token-create-modal")).toBeVisible();
  const wizard = page.getByTestId("token-create-wizard");
  await expect(wizard.getByTestId("token-scope-user")).toBeVisible();
  await expect(wizard.getByTestId("token-scope-organization")).toHaveCount(0);
  await expect(wizard.getByTestId("token-scope-project")).toHaveCount(0);

  await wizard.getByTestId("token-name-input").fill("dev-personal-alerts");
  await wizard.getByRole("button", { name: "Continuer" }).click();
  await wizard.getByTestId("token-perm-scans:write").uncheck();
  await wizard.getByTestId("token-perm-scans:read").check();
  await wizard.getByTestId("token-perm-alerts:read").check();

  const endpoint = `${server.baseUrl}/api/v1/organizations/${server.orgSlug}/tokens`;
  const created = page.waitForResponse((res) =>
    res.url() === endpoint && res.request().method() === "POST",
  );
  await wizard.getByTestId("create-token-btn").click();
  const res = await created;
  expect(res.status()).toBe(201);
  expect(res.request().postDataJSON()).toMatchObject({
    name: "dev-personal-alerts",
    scope: "user",
    permissions: ["scans:read", "alerts:read"],
  });

  const rawPat = (await page.getByTestId("one-time-raw-token").innerText()).trim();
  expect(rawPat.startsWith("ephor_user_")).toBe(true);

  const selfResp = await page.request.get(`${server.baseUrl}/api/v1/tokens/self`, {
    headers: { Authorization: `Bearer ${rawPat}` },
  });
  expect(selfResp.status()).toBe(200);
  expect(await selfResp.json()).toMatchObject({
    scope: "user",
    permissions: ["scans:read", "alerts:read"],
  });

  const alertsResp = await page.request.get(
    `${server.baseUrl}/api/v1/organizations/${server.orgSlug}/alerts`,
    { headers: { Authorization: `Bearer ${rawPat}` } },
  );
  expect(alertsResp.status()).toBe(200);

  const triageDenied = await page.request.post(
    `${server.baseUrl}/api/v1/projects/${server.orgSlug}/${server.projectSlug}/scans`,
    {
      headers: { Authorization: `Bearer ${rawPat}` },
      data: { context: { commit_sha: "abc1234" }, report: {} },
    },
  );
  expect(triageDenied.status()).toBe(403);

  let revocations = 0;
  page.on("request", (request) => {
    if (request.url().startsWith(`${endpoint}/`) && request.method() === "DELETE") revocations++;
  });

  await page.locator('[data-testid^="revoke-token-"]').first().click();
  const dialog = page.getByRole("alertdialog");
  await expect(dialog).toBeVisible();
  await expect(dialog.getByTestId("confirm-dialog-cancel")).toBeFocused();
  await dialog.getByTestId("confirm-dialog-cancel").click();
  await expect(dialog).toHaveCount(0);
  expect(revocations).toBe(0);

  await page.locator('[data-testid^="revoke-token-"]').first().click();
  await expect(dialog).toBeVisible();
  await dialog.getByTestId("confirm-dialog-confirm").click();
  await expect(dialog).toHaveCount(0);
  await expect(page.getByTestId("tokens-table-card")).not.toContainText("dev-personal-alerts");
  await page.getByTestId("toggle-revoked-tokens").click();
  await expect(page.getByTestId("tokens-table-card")).toContainText("dev-personal-alerts");
  await expect(page.getByTestId("tokens-table-card")).toContainText("Révoqué");
  const afterRevoke = await page.request.get(`${server.baseUrl}/api/v1/tokens/self`, {
    headers: { Authorization: `Bearer ${rawPat}` },
  });
  expect(afterRevoke.status()).toBe(401);
});

test("Deleting projects, SCM integrations, SSO, and LDAP providers requires explicit confirmation", async ({
  page,
}) => {
  await createE2eProject(server, {
    slug: "temp-delete-project",
    name: "Temp Delete Project",
  });
  await page.route(/\/integrations\/(gitlab|github)\/[^/]+\/(projects\?|repositories$)/, (route) =>
    route.fulfill({ json: [] }),
  );
  await loginToAdmin(page, "projects");

  const dialog = page.getByRole("alertdialog");
  const apiBase = `${server.baseUrl}/api/v1/organizations/${server.orgSlug}`;

  async function expectCancelThenDelete(
    trigger: ReturnType<Page["locator"]>,
    deleteUrlPrefix: string,
  ) {
    let deleteCount = 0;
    const listener = (request: { url: () => string; method: () => string }) => {
      if (request.url().startsWith(deleteUrlPrefix) && request.method() === "DELETE") {
        deleteCount++;
      }
    };
    page.on("request", listener);
    try {
      await expect(trigger).toHaveClass(/cc-btn-danger/);
      await trigger.click();
      await expect(dialog).toBeVisible();
      await expect(dialog.getByTestId("confirm-dialog-cancel")).toBeFocused();
      await page.keyboard.press("Escape");
      await expect(dialog).toHaveCount(0);
      expect(deleteCount).toBe(0);

      await trigger.click();
      await expect(dialog).toBeVisible();
      const deleted = page.waitForResponse(
        (res) => res.url().startsWith(deleteUrlPrefix) && res.request().method() === "DELETE",
      );
      await dialog.getByTestId("confirm-dialog-confirm").click();
      expect((await deleted).ok()).toBe(true);
      await expect(dialog).toHaveCount(0);
    } finally {
      page.off("request", listener);
    }
  }

  // 1. Project deletion
  await expect(page.getByTestId("project-row-temp-delete-project")).toBeVisible();
  await expectCancelThenDelete(
    page.getByTestId("delete-project-temp-delete-project"),
    `${apiBase}/projects/temp-delete-project`,
  );
  await expect(page.getByTestId("project-row-temp-delete-project")).toHaveCount(0);

  // 2. SSO OIDC deletion (delete provider created in earlier test)
  await page.getByTestId("admin-nav-sso").click();
  await expect(page.getByTestId("oidc-provider-row-test-oidc-provider")).toBeVisible();
  await expectCancelThenDelete(
    page.getByTestId("oidc-delete-test-oidc-provider"),
    `${apiBase}/auth/oidc/test-oidc-provider`,
  );
  await expect(page.getByTestId("oidc-provider-row-test-oidc-provider")).toHaveCount(0);

  // 3. LDAP / AD deletion (delete directory created in earlier test)
  await page.getByTestId("admin-nav-ldap").click();
  await expect(page.getByTestId("ldap-provider-row-test-ldap-directory")).toBeVisible();
  await expectCancelThenDelete(
    page.getByTestId("ldap-delete-btn-test-ldap-directory"),
    `${apiBase}/auth/ldap/`,
  );
  await expect(page.getByTestId("ldap-provider-row-test-ldap-directory")).toHaveCount(0);

  // 4. GitLab connection deletion
  await page.getByTestId("admin-nav-gitlab").click();
  await page.getByTestId("scm-source-mode-private-gitlab").click();
  const updatedGitLabSelector = page
    .locator('[data-testid^="gitlab-conn-select-"]')
    .filter({ hasText: "GitLab configuration updated" });
  await expect(updatedGitLabSelector).toBeVisible();
  await expectCancelThenDelete(
    page.getByRole("button", { name: "Supprimer" }).first(),
    `${apiBase}/integrations/gitlab/`,
  );
  await expect(updatedGitLabSelector).toHaveCount(0);

  // 5. GitHub installation deletion
  await page.getByTestId("admin-nav-github").click();
  await page.getByTestId("scm-source-mode-private-github").click();
  const ghList = page.getByTestId("gh-installations-list");
  const githubSelector = ghList
    .locator('[data-testid^="gh-inst-select-"]')
    .filter({ hasText: "GitHub App" });
  await expect(githubSelector).toBeVisible();
  await expectCancelThenDelete(
    ghList.getByRole("button", { name: /Supprimer/i }).first(),
    `${apiBase}/integrations/github/`,
  );
  await expect(githubSelector).toHaveCount(0);
});

