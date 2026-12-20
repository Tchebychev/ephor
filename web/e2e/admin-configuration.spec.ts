import { generateKeyPairSync, randomBytes } from "node:crypto";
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

async function loginToAdmin(page: Page, tab: string) {
  await page.goto(`${server.baseUrl}/admin/${tab}`);
  await page.getByTestId("login-email-input").fill(server.adminEmail);
  await page.getByTestId("login-password-input").fill(server.adminPassword);
  await page.getByTestId("login-submit-btn").click();
  await expect(page.getByTestId("admin-page")).toBeVisible();
}

test("GitLab configuration validates each step before saving and preserves the stored token on edit", async ({
  page,
}) => {
  await page.route(/\/integrations\/gitlab\/[^/]+\/projects\?/, (route) =>
    route.fulfill({ json: [] }),
  );
  const endpoint = `${server.baseUrl}/api/v1/organizations/${server.orgSlug}/integrations/gitlab`;
  let creations = 0;
  page.on("request", (request) => {
    if (request.url() === endpoint && request.method() === "POST") creations++;
  });

  await loginToAdmin(page, "gitlab");
  const form = page.getByTestId("gitlab-connection-form-card");
  const name = form.getByRole("textbox", { name: "Nom d’affichage" });
  const token = form.getByLabel("Jeton du bot", { exact: true });
  const next = form.getByRole("button", { name: "Continuer" });
  const back = form.getByRole("button", { name: "Retour" });

  await expect(form.getByRole("heading", { name: "Identifier l’instance" })).toBeVisible();
  await expect(form.getByLabel("URL de base GitLab", { exact: true })).toBeVisible();
  await expect(token).toHaveCount(0);
  await next.click();
  await expect(name).toBeFocused();
  await name.fill("   ");
  await next.click();
  await expect(name).toBeFocused();

  await name.fill("GitLab configuration test");
  await name.press("Enter");
  await expect(form.getByRole("heading", { name: "Configurer l’accès" })).toBeFocused();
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

  const created = page.waitForResponse((response) =>
    response.url() === endpoint && response.request().method() === "POST",
  );
  await form.getByRole("button", { name: "Créer la connexion GitLab" }).click();
  expect((await created).status()).toBe(201);
  await expect(name).toHaveValue("");

  await page.getByRole("button", { name: "Modifier", exact: true }).click();
  await expect(name).toHaveValue("GitLab configuration test");
  await name.fill("GitLab configuration updated");
  await next.click();
  await expect(token).toHaveValue("");
  await next.click();

  const updated = page.waitForResponse((response) =>
    response.url().startsWith(`${endpoint}/`) && response.request().method() === "PUT",
  );
  await form.getByRole("button", { name: "Enregistrer les modifications" }).click();
  const response = await updated;
  expect(response.ok()).toBe(true);
  expect(response.request().postDataJSON()).not.toHaveProperty("access_token");
  await expect(page.getByText("GitLab configuration updated", { exact: true })).toBeVisible();
});

test("GitHub configuration keeps the draft after a server rejection and can be corrected", async ({
  page,
}) => {
  await page.route(/\/integrations\/github\/[^/]+\/repositories$/, (route) =>
    route.fulfill({ json: [] }),
  );
  const endpoint = `${server.baseUrl}/api/v1/organizations/${server.orgSlug}/integrations/github`;

  await loginToAdmin(page, "github");
  const wizard = page.getByRole("form", { name: "Configurer une GitHub App" });
  await expect(wizard).toBeVisible();
  const next = wizard.getByRole("button", { name: "Continuer" });
  const back = wizard.getByRole("button", { name: "Retour" });
  const submit = wizard.getByRole("button", { name: "Ajouter la GitHub App" });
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

  const rejected = page.waitForResponse((response) =>
    response.url() === endpoint && response.request().method() === "POST",
  );
  await submit.click();
  expect((await rejected).status()).toBe(400);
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
  await next.click();
  const saved = page.waitForResponse((response) =>
    response.url() === endpoint && response.request().method() === "POST",
  );
  await submit.click();
  expect((await saved).status()).toBe(201);
  await expect(wizard.getByRole("heading", { name: "Identifier l’instance" })).toBeFocused();
  await expect(page.getByTestId("gh-installations-list").getByText("GitHub App", { exact: true })).toBeVisible();
});

test("OIDC settings validate public JWKS and group mappings without exposing the stored client secret", async ({
  page,
}) => {
  const endpoint = `${server.baseUrl}/api/v1/organizations/${server.orgSlug}/auth/oidc`;
  await loginToAdmin(page, "sso");
  const wizard = page.getByTestId("oidc-provider-form");
  const next = wizard.getByRole("button", { name: "Continuer" });
  const submit = wizard.getByRole("button", { name: "Enregistrer", exact: true });
  const enabled = wizard.getByTestId("oidc-enabled-checkbox");
  const clientId = wizard.getByTestId("oidc-client-id-input");
  const secret = wizard.getByTestId("oidc-client-secret-input");

  await expect(wizard.getByRole("heading", { name: "Identifier le fournisseur" })).toBeVisible();
  await expect(clientId).toHaveCount(0);
  await wizard.getByTestId("oidc-display-name-input").fill("Test OIDC provider");
  await wizard.getByTestId("oidc-slug-input").fill("test-idp");
  await wizard.getByTestId("oidc-issuer-input").fill("https://idp.example.com/realms/ephor");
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

  const created = page.waitForResponse((response) =>
    response.url() === endpoint && response.request().method() === "POST",
  );
  await submit.click();
  const response = await created;
  expect(response.status()).toBe(201);
  expect(await response.json()).toMatchObject({
    has_client_secret: true,
    pinned_jwks_enabled: false,
    group_mappings: [{ idp_group: "test-engineering", org_role: "developer" }],
  });

  const savedProvider = page.getByTestId("oidc-provider-row-test-idp");
  await expect(savedProvider).toBeVisible();
  const [formBox, providerBox] = await Promise.all([wizard.boundingBox(), savedProvider.boundingBox()]);
  assert(formBox && providerBox, "The form and the saved provider must be visible");
  expect(formBox.y + formBox.height).toBeLessThan(providerBox.y);

  await page.getByTestId("oidc-edit-test-idp").click();
  await expect(wizard.getByRole("heading", { name: "Identifier le fournisseur" })).toBeFocused();
  await expect(wizard.getByTestId("oidc-slug-input")).toBeDisabled();
  await next.click();
  await expect(secret).toHaveValue("");
  await wizard.getByRole("checkbox", { name: "Supprimer le secret client stocké" }).check();
  await expect(secret).toBeDisabled();
  await next.click();
  await expect(row.getByLabel("Groupe IdP")).toHaveValue("test-engineering");
  const updated = page.waitForResponse((res) =>
    res.url() === `${endpoint}/test-idp` && res.request().method() === "PUT",
  );
  await submit.click();
  expect(await (await updated).json()).toMatchObject({ has_client_secret: false });
});

test("LDAP wizard fills the content width and places its step guide next to the fields on desktop", async ({
  page,
}) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  await loginToAdmin(page, "ldap");
  const wizard = page.getByTestId("ldap-provider-form");
  const inventory = page.getByTestId("ldap-providers-table");
  const steps = wizard.getByRole("list", { name: "Étapes de configuration" });
  const help = page.getByText("À cette étape", { exact: true });
  const name = wizard.getByTestId("ldap-display-name-input");
  const slug = wizard.getByTestId("ldap-slug-input");
  await expect(name).toBeVisible();

  async function measureLayout() {
    const [card, list, progress, guide, firstField, secondField] = await Promise.all([
      wizard.boundingBox(), inventory.boundingBox(), steps.boundingBox(),
      help.boundingBox(), name.boundingBox(), slug.boundingBox(),
    ]);
    assert(card && list && progress && guide && firstField && secondField, "The form and its guide must be visible");
    expect(Math.abs(card.x - list.x)).toBeLessThanOrEqual(1);
    expect(Math.abs(card.width - list.width)).toBeLessThanOrEqual(1);
    expect(card.y + card.height).toBeLessThan(list.y);
    return { card, progress, guide, firstField, secondField };
  }

  const desktop = await measureLayout();
  expect(desktop.progress.x + desktop.progress.width).toBeLessThan(desktop.firstField.x);
  expect(desktop.guide.x).toBeLessThan(desktop.firstField.x);
  expect(Math.abs(desktop.firstField.y - desktop.secondField.y)).toBeLessThanOrEqual(1);

  await page.setViewportSize({ width: 320, height: 640 });
  const mobile = await measureLayout();
  expect(mobile.guide.y + mobile.guide.height).toBeLessThan(mobile.firstField.y);
  expect(mobile.firstField.y + mobile.firstField.height).toBeLessThan(mobile.secondField.y);
  expect(mobile.card.x + mobile.card.width).toBeLessThanOrEqual(320);
});

test("LDAP requires a bind password only when creating a directory and restarts after cancelling an edit", async ({
  page,
}) => {
  const endpoint = `${server.baseUrl}/api/v1/organizations/${server.orgSlug}/auth/ldap`;
  await loginToAdmin(page, "ldap");
  const wizard = page.getByTestId("ldap-provider-form");
  const next = wizard.getByRole("button", { name: "Continuer" });
  const submit = wizard.getByRole("button", { name: "Enregistrer", exact: true });
  const password = wizard.getByTestId("ldap-bind-password-input");
  const tls = wizard.getByTestId("ldap-tls-mode-select");
  const name = wizard.getByTestId("ldap-display-name-input");

  await expect(wizard.getByRole("heading", { name: "Configurer la connexion LDAP" })).toBeVisible();
  await name.fill("Test LDAP directory");
  await wizard.getByTestId("ldap-slug-input").fill("test-directory");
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

  const created = page.waitForResponse((response) =>
    response.url() === endpoint && response.request().method() === "POST",
  );
  await submit.click();
  expect((await created).status()).toBe(201);

  const confirmation = wizard.getByTestId("ldap-form-success");
  await expect(confirmation).toBeVisible();
  const spaceAbove = await confirmation.evaluate((message) => {
    const preceding = message.previousElementSibling;
    if (!preceding) throw new Error("Expected the confirmation after the wizard content");
    return message.getBoundingClientRect().top - preceding.getBoundingClientRect().bottom;
  });
  expect(spaceAbove).toBeGreaterThanOrEqual(12);

  await page.getByTestId("ldap-edit-btn-test-directory").click();
  await expect(wizard.getByRole("heading", { name: "Configurer la connexion LDAP" })).toBeFocused();
  await expect(name).toHaveValue("Test LDAP directory");
  await next.click();
  await expect(password).toHaveValue("");
  await next.click();
  await expect(submit).toBeVisible();
  await wizard.getByRole("button", { name: "Annuler" }).click();
  await expect(name).toHaveValue("");
  await expect(wizard.getByTestId("ldap-slug-input")).toBeEnabled();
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
  const banner = page.getByTestId("one-time-webhook-secret-banner");
  await expect(banner).toBeVisible();
  await expect(banner.getByRole("heading")).toBeFocused();
  await expect(name).toHaveValue("");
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
  const wizard = page.getByTestId("token-create-wizard");
  const table = page.getByTestId("tokens-table-card");
  await expect(wizard.getByRole("heading", { name: "Choisir le périmètre du jeton" })).toBeVisible();

  // Variant B alignment: wizard matches table width and places steps left of fields.
  const [wizardBox, tableBox, stepsBox, nameBox] = await Promise.all([
    wizard.boundingBox(),
    table.boundingBox(),
    wizard.getByRole("list", { name: "Étapes de configuration" }).boundingBox(),
    wizard.getByTestId("token-name-input").boundingBox(),
  ]);
  assert(wizardBox && tableBox && stepsBox && nameBox);
  expect(Math.abs(wizardBox.width - tableBox.width)).toBeLessThanOrEqual(1);
  expect(wizardBox.y + wizardBox.height).toBeLessThan(tableBox.y);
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
  await expect(page.getByTestId("tokens-table-card")).toContainText("Révoqué");
  const afterRevoke = await page.request.get(`${server.baseUrl}/api/v1/tokens/self`, {
    headers: { Authorization: `Bearer ${rawPat}` },
  });
  expect(afterRevoke.status()).toBe(401);
});

test("Deleting projects, SCM integrations, SSO, and LDAP providers requires explicit confirmation", async ({
  page,
}) => {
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
  await page.getByTestId("project-slug-input").fill("temp-delete-proj");
  await page.getByTestId("project-name-input").fill("Temp Delete Project");
  await page.getByTestId("create-project-btn").click();
  await expect(page.getByTestId("project-row-temp-delete-proj")).toBeVisible();
  await expectCancelThenDelete(
    page.getByTestId("delete-project-temp-delete-proj"),
    `${apiBase}/projects/temp-delete-proj`,
  );
  await expect(page.getByTestId("project-row-temp-delete-proj")).toHaveCount(0);

  // 2. SSO OIDC deletion (delete provider created in earlier test)
  await page.getByTestId("admin-nav-sso").click();
  await expect(page.getByTestId("oidc-provider-row-test-idp")).toBeVisible();
  await expectCancelThenDelete(
    page.getByTestId("oidc-delete-test-idp"),
    `${apiBase}/auth/oidc/test-idp`,
  );
  await expect(page.getByTestId("oidc-provider-row-test-idp")).toHaveCount(0);

  // 3. LDAP / AD deletion (delete directory created in earlier test)
  await page.getByTestId("admin-nav-ldap").click();
  await expect(page.getByTestId("ldap-provider-row-test-directory")).toBeVisible();
  await expectCancelThenDelete(
    page.getByTestId("ldap-delete-btn-test-directory"),
    `${apiBase}/auth/ldap/`,
  );
  await expect(page.getByTestId("ldap-provider-row-test-directory")).toHaveCount(0);

  // 4. GitLab connection deletion
  await page.getByTestId("admin-nav-gitlab").click();
  await expect(page.getByText("GitLab configuration updated", { exact: true })).toBeVisible();
  await expectCancelThenDelete(
    page.getByRole("button", { name: "Supprimer" }).first(),
    `${apiBase}/integrations/gitlab/`,
  );
  await expect(page.getByText("GitLab configuration updated", { exact: true })).toHaveCount(0);

  // 5. GitHub installation deletion
  await page.getByTestId("admin-nav-github").click();
  const ghList = page.getByTestId("gh-installations-list");
  await expect(ghList.getByText("GitHub App", { exact: true })).toBeVisible();
  await expectCancelThenDelete(
    ghList.getByRole("button", { name: /Supprimer/i }).first(),
    `${apiBase}/integrations/github/`,
  );
  await expect(ghList.getByText("GitHub App", { exact: true })).toHaveCount(0);
});

