import { expect, test } from "@playwright/test";

import { startE2eServer, type E2eServerContext } from "./helpers/server-harness";

let server: E2eServerContext;

test.beforeAll(async () => {
  server = await startE2eServer();
});

test.afterAll(async () => {
  if (server) {
    await server.stop();
  }
});

test("Command Center SPA: login, zero-CDN, filtering, redacted Secrets, live triage, QG update, and admin views", async ({
  page,
}) => {
  const externalRequests: string[] = [];
  const pageErrors: string[] = [];

  page.on("request", (req) => {
    const rawUrl = req.url();
    if (rawUrl.startsWith("data:") || rawUrl.startsWith("blob:")) return;
    try {
      const parsed = new URL(rawUrl);
      if (parsed.hostname !== "127.0.0.1" && parsed.hostname !== "localhost") {
        externalRequests.push(rawUrl);
      }
    } catch {
      externalRequests.push(rawUrl);
    }
  });

  page.on("pageerror", (err) => {
    pageErrors.push(err.message);
  });

  // 1. Unauthenticated visit renders LoginPage
  await page.goto(server.baseUrl, { waitUntil: "networkidle" });
  await expect(page.getByTestId("login-page")).toBeVisible();

  // Verify invalid credentials surface an inline error
  await page.getByTestId("login-email-input").fill(server.adminEmail);
  await page.getByTestId("login-password-input").fill("Wrong-Password-000");
  await page.getByTestId("login-submit-btn").click();
  await expect(page.getByTestId("login-error")).toBeVisible();

  // 2. Authenticate with real Argon2id credentials -> opaque HttpOnly session cookie
  await page.getByTestId("login-password-input").fill(server.adminPassword);
  await page.getByTestId("login-submit-btn").click();
  await expect(page.getByTestId("command-center-workbench")).toBeVisible();

  // Verify ZERO auth/session/CSRF tokens stored in localStorage or sessionStorage
  const storageAudit = await page.evaluate(() => ({
    localKeys: Object.keys(window.localStorage),
    sessionKeys: Object.keys(window.sessionStorage),
  }));
  expect(storageAudit.localKeys).toEqual([]);
  expect(storageAudit.sessionKeys).toEqual([]);

  // Verify dark theme default & light/dark toggle works
  await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");
  await page.getByTestId("theme-toggle").click();
  await expect(page.locator("html")).toHaveAttribute("data-theme", "light");
  await page.getByTestId("theme-toggle").click();
  await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");

  // 3. Initial Command Center state: 3 Open alerts, 1 SuppressedInCode, Security Gate FAIL (3)
  await expect(page.getByTestId("bucket-count-open")).toHaveText("3");
  await expect(page.getByTestId("bucket-count-suppressed")).toHaveText("1");
  await expect(page.getByTestId("bucket-count-triaged")).toHaveText("0");
  await expect(page.getByTestId("quality-gate-bar")).toContainText("Security Gate");
  await expect(page.getByTestId("quality-gate-badge")).toContainText("FAIL");
  await expect(page.getByTestId("quality-gate-badge")).toContainText("3");

  await page.goto(`${server.baseUrl}/?org=${server.orgSlug}&project=${server.projectSlug}`);
  const gitRefPicker = page
    .getByRole("navigation", { name: "Sections du projet" })
    .getByRole("group", { name: "Référence Git" });
  await expect(gitRefPicker.getByText("Branche : main")).toBeVisible();
  await gitRefPicker.getByText("Référence Git active").click();
  const refSearch = gitRefPicker.getByRole("searchbox", { name: "Rechercher une branche ou un tag" });
  await expect(refSearch).toBeVisible();
  await refSearch.fill("main");
  const branchGroup = gitRefPicker.getByRole("group", { name: "Branches" });
  const tagGroup = gitRefPicker.getByRole("group", { name: "Tags" });
  await expect(branchGroup.getByRole("button", { name: /^Branche : main/ })).toBeVisible();
  await expect(tagGroup.getByRole("button", { name: "Tag : main" })).toBeVisible();
  await expect(gitRefPicker.getByRole("button", { name: "Toutes les références" })).toHaveCount(0);
  await tagGroup.getByRole("button", { name: "Tag : main" }).click();
  await expect(gitRefPicker.getByText("Tag : main")).toBeVisible();
  await expect(page.getByTestId("alerts-empty-state")).toBeVisible();
  await expect(page.getByTestId("bucket-count-suppressed")).toHaveText("0");
  await expect(page.getByTestId("quality-gate-badge")).toHaveText("PASS");
  await page.getByTestId("bucket-nav-all").click();
  await page.getByTestId("filter-pillar-sast").click();
  await page.getByTestId("filter-severity-high").click();
  await expect(page.getByTestId("bucket-count-all")).toHaveText("0");
  await expect(page.getByTestId("alerts-empty-state")).toBeVisible();
  await page.reload();
  await expect(gitRefPicker.getByText("Tag : main")).toBeVisible();
  await page.goBack();
  await expect(gitRefPicker.getByText("Branche : main")).toBeVisible();
  await expect(page.getByTestId("bucket-count-open")).toHaveText("3");
  await page.getByTestId("scope-global-btn").click();
  await expect(gitRefPicker).toHaveCount(0);

  const inspector = page.getByTestId("alert-inspector");
  const closeInspector = inspector.getByRole("button", { name: "Fermer le détail de l'alerte" });
  const tableWidth = () =>
    page.getByTestId("alerts-table-scroll").evaluate((table) => table.clientWidth);
  await expect(inspector).toHaveCount(0);
  const fullTableWidth = await tableWidth();

  // 4. Multi-pillar filtering (SAST / SCA / Secrets) + unified inline diffs + SCM file permalinks
  await page.getByTestId("filter-pillar-sast").click();
  const sastRow = page.locator('[data-pillar="sast"]');
  await expect(sastRow).toHaveCount(1);
  await expect(page.locator('[data-pillar="sca"]')).toHaveCount(0);
  await expect(page.locator('[data-pillar="secrets"]')).toHaveCount(0);
  await sastRow.click();
  await expect(page.getByTestId("inspector-snippet-card")).toHaveCount(0);
  await expect(page.getByTestId("sast-inline-diff")).toBeVisible();
  await expect(page.locator('[data-diff-kind="removed"]')).toContainText("cursor.execute(f\"SELECT");
  await expect(page.locator('[data-diff-kind="added"]')).toContainText('WHERE ref = %s", (customer_ref,)');
  await expect(page.getByTestId("inspector-scm-link")).toHaveAttribute(
    "href",
    "https://github.com/acme/payments-api/blob/9f3c2a1b0d4e5f6a7b8c9d0e1f2a3b4c5d6e7f80/src/billing/invoices.py#L47",
  );

  expect(await tableWidth()).toBeLessThan(fullTableWidth);
  await closeInspector.click();
  await expect(inspector).toHaveCount(0);
  await expect(sastRow).toBeFocused();
  await expect.poll(tableWidth).toBe(fullTableWidth);
  await expect(page).not.toHaveURL(/[?&]alert=/);

  await page.getByTestId("filter-pillar-sca").click();
  const scaRow = page.locator('[data-pillar="sca"]');
  await expect(scaRow).toHaveCount(1);
  await expect(inspector).toHaveCount(0);
  await scaRow.press("Enter");
  await expect(closeInspector).toBeFocused();
  await expect(page.getByTestId("inspector-fixed-version")).toContainText("2.2.3 → 2.3.1");
  await expect(page.getByTestId("inspector-remediation-card")).toContainText("Upgrade urllib3");
  await expect(page.getByTestId("inspector-snippet-card")).toHaveCount(0);
  await expect(page.getByTestId("sca-inline-diff")).toBeVisible();
  await expect(page.locator('[data-diff-kind="context"]')).toHaveCount(2);
  await expect(page.locator('[data-diff-kind="removed"]')).toContainText('version = "2.2.3"');
  await expect(page.locator('[data-diff-kind="added"]')).toContainText('version = "2.3.1"');
  await expect(page.locator('[data-diff-kind="removed"] mark')).toHaveText("2.2.3");
  await expect(page.locator('[data-diff-kind="added"] mark')).toHaveText("2.3.1");
  await expect(page.getByTestId("inspector-scm-link")).toHaveAttribute(
    "href",
    "https://github.com/acme/payments-api/blob/9f3c2a1b0d4e5f6a7b8c9d0e1f2a3b4c5d6e7f80/poetry.lock#L312-L314",
  );

  await page.getByTestId("filter-pillar-secrets").click();
  await expect(page.locator('[data-pillar="secrets"]')).toHaveCount(1);

  // 5. Secrets are marked for modification without exposing the raw value.
  await expect(page.getByTestId("secrets-redaction-notice")).toBeVisible();
  await expect(page.getByTestId("inspector-scm-link")).toHaveAttribute(
    "href",
    "https://github.com/acme/payments-api/blob/9f3c2a1b0d4e5f6a7b8c9d0e1f2a3b4c5d6e7f80/deploy/prod.env#L14",
  );
  await expect(page.getByText("~ À modifier", { exact: true })).toBeVisible();
  const secretSnippet = page.getByRole("region", { name: "Extrait à modifier (SECRETS)" });
  const secretLine = secretSnippet.locator('[data-diff-kind="modify"]');
  await expect(secretLine.getByText("~", { exact: true })).toBeVisible();
  await expect(secretLine).toContainText("REDACTED");
  await expect(
    secretSnippet.locator('[data-diff-kind="removed"], [data-diff-kind="added"]'),
  ).toHaveCount(0);
  await expect(page.getByTestId("alert-event-timeline")).toBeVisible();

  const domSnapshot = await page.evaluate(() => ({
    text: document.body.innerText,
    html: document.body.innerHTML,
  }));
  expect(domSnapshot.text).not.toContain(server.rawSecretValue);
  expect(domSnapshot.html).not.toContain(server.rawSecretValue);

  // Reset filters, test Severity + Search filtering
  await page.getByTestId("reset-filters-btn").click();
  await page.getByTestId("filter-severity-critical").click();
  await expect(page.locator('[data-severity="critical"]')).toHaveCount(1);
  await page.getByTestId("filter-severity-all").click();

  await page.getByTestId("workbench-search-input").fill("urllib3");
  await expect(page.locator('[data-pillar="sca"]')).toHaveCount(1);
  await page.getByTestId("workbench-search-input").fill("");
  await expect(page.locator('[data-testid^="alert-row-"]')).toHaveCount(3);

  // 6. Live Triage: empty reason validation, then triage all 3 blocking alerts -> Security Gate PASS
  await page.locator('[data-pillar="secrets"]').first().click();
  await expect(page.getByTestId("triage-btn-mitigated")).toHaveText("Mitigated (Revoked)");
  await page.getByTestId("triage-btn-mitigated").click();
  await expect(page.getByTestId("triage-error")).toBeVisible();

  await page
    .getByTestId("triage-reason-input")
    .fill("IAM key revoked and rotated in AWS Secrets Manager");
  await page.getByTestId("triage-btn-mitigated").click();

  await expect(page.getByTestId("bucket-count-open")).toHaveText("2");
  await expect(page.getByTestId("bucket-count-triaged")).toHaveText("1");
  await expect(page.getByTestId("quality-gate-badge")).toContainText("2");

  // Triage SAST finding as FalsePositive
  await page.locator('[data-pillar="sast"]').first().click();
  await page
    .getByTestId("triage-reason-input")
    .fill("Internal validated constant; parameterized in wrapper");
  await page.getByTestId("triage-btn-false_positive").click();

  await expect(page.getByTestId("bucket-count-open")).toHaveText("1");
  await expect(page.getByTestId("bucket-count-triaged")).toHaveText("2");

  // Triage SCA finding as AcceptedRisk with expiration date -> Security Gate flips to PASS!
  await page.locator('[data-pillar="sca"]').first().click();
  await page.getByTestId("triage-reason-input").fill("Upgrade scheduled for next maintenance window");
  await page.getByTestId("triage-expires-input").fill("2027-06-30");
  await page.getByTestId("triage-btn-accepted_risk").click();

  await expect(page.getByTestId("bucket-count-open")).toHaveText("0");
  await expect(page.getByTestId("bucket-count-triaged")).toHaveText("3");
  await expect(page.getByTestId("quality-gate-badge")).toHaveText("PASS");

  // Inspect Triées bucket & verify immutable AlertEvent timeline + live comment
  await page.getByTestId("bucket-nav-triaged").click();
  await expect(page.locator('[data-testid^="alert-row-"]')).toHaveCount(3);
  await page.locator('[data-pillar="secrets"]').first().click();
  await expect(page.getByTestId("active-triage-summary")).toContainText("Mitigated (Revoked)");
  await expect(page.getByTestId("alert-event-triaged").first()).toBeVisible();

  await page.getByTestId("comment-input").fill("Confirmed zero active sessions on old IAM key.");
  await page.getByTestId("comment-submit").click();
  await expect(page.getByTestId("alert-event-commented").first()).toContainText(
    "Confirmed zero active sessions on old IAM key.",
  );

  // Full page reload confirms PostgreSQL session + triage state + Security Gate persist!
  await page.reload({ waitUntil: "networkidle" });
  await expect(page.getByTestId("command-center-workbench")).toBeVisible();
  await expect(page.getByTestId("bucket-count-open")).toHaveText("0");
  await expect(page.getByTestId("bucket-count-triaged")).toHaveText("3");
  await expect(page.getByTestId("quality-gate-badge")).toHaveText("PASS");

  // 7. Admin Views: Team CRUD, Project CRUD, One-Time API Token, and AuditLog
  await page.getByTestId("admin-nav-organizations").click();
  await expect(page.getByTestId("admin-page")).toBeVisible();
  await page.getByTestId("open-teams-modal").click();
  const teamsDialog = page.getByRole("dialog", { name: "Équipes" });
  await expect(teamsDialog).toBeVisible();
  await expect(page.getByTestId("team-slug-input")).toHaveCount(0);
  await page.getByTestId("team-name-input").fill("AppSec Core");
  await page.getByTestId("create-team-btn").click();
  await expect(teamsDialog.getByTestId("team-item-appsec-core")).toBeVisible();
  await teamsDialog.getByRole("button", { name: "Fermer" }).click();

  await page.getByTestId("admin-nav-projects").click();
  await page.getByTestId("open-project-create-modal").click();
  const projectEditor = page.getByTestId("project-editor-modal");
  await expect(projectEditor).toBeVisible();
  await expect(projectEditor.getByTestId("project-slug-input")).toHaveCount(0);
  await projectEditor.getByTestId("project-name-input").fill("Checkout Web");
  await projectEditor.getByTestId("create-project-btn").click();
  await expect(projectEditor).toBeHidden();
  await expect(page.getByTestId("project-row-checkout-web")).toBeVisible();

  await page.getByTestId("admin-nav-tokens").click();
  await page.getByTestId("open-token-create-modal").click();
  await page.getByTestId("token-name-input").fill("ci-e2e-runner");
  await page.getByTestId("token-scope-organization").check();
  await page.getByTestId("token-create-wizard").getByRole("button", { name: "Continuer" }).click();
  await page.getByTestId("create-token-btn").click();
  await expect(page.getByTestId("one-time-token-banner")).toBeVisible();
  const rawToken = (await page.getByTestId("one-time-raw-token").innerText()).trim();
  expect(rawToken.startsWith("ephor_org_")).toBe(true);

  await page.getByTestId("dismiss-token-banner").click();
  await expect(page.getByTestId("one-time-token-banner")).toHaveCount(0);
  const bodyAfterDismiss = await page.evaluate(() => document.body.innerText);
  expect(bodyAfterDismiss).not.toContain(rawToken);
  await expect(page.getByTestId("tokens-table-card")).toContainText("ci-e2e-runner");

  // Revoke API token (with confirmation dialog) and verify status flips to Révoqué
  await page.locator('[data-testid^="revoke-token-"]').first().click();
  await expect(page.getByRole("alertdialog")).toBeVisible();
  await page.getByTestId("confirm-dialog-confirm").click();
  await expect(page.getByTestId("tokens-table-card")).not.toContainText("ci-e2e-runner");
  await page.getByTestId("toggle-revoked-tokens").click();
  await expect(page.getByTestId("tokens-table-card")).toContainText("ci-e2e-runner");
  await expect(page.getByTestId("tokens-table-card")).toContainText("Révoqué");

  // AuditLog verification & JSON export
  await page.getByTestId("admin-nav-audit").click();
  await expect(page.getByTestId("audit-log-table")).toContainText("api_token.revoked");
  await expect(page.getByTestId("audit-log-table")).toContainText("api_token.created");
  await expect(page.getByTestId("audit-log-table")).toContainText("alert.triaged");
  await expect(page.getByTestId("audit-log-table")).toContainText("project.created");
  await page.getByTestId("audit-export-btn").click();
  await expect(page.getByTestId("audit-export-status")).toContainText("téléchargé(s)");

  // 7b. Dedicated Projects overview (/projects) & Header project quick-jump
  await page.getByTestId("scope-projects-btn").click();
  await expect(page.getByTestId("projects-overview-page")).toBeVisible();
  await expect(page.getByTestId("project-overview-row-checkout-web")).toBeVisible();
  await expect(page.getByTestId(`project-overview-row-${server.projectSlug}`)).toBeVisible();

  await page.getByTestId("projects-header-search-input").fill("checkout");
  await expect(page.getByTestId("project-overview-row-checkout-web")).toBeVisible();
  await expect(page.getByTestId(`project-overview-row-${server.projectSlug}`)).toHaveCount(0);

  // Clicking a project row opens its scoped Workbench with back-to-projects breadcrumb
  await page.getByTestId("project-overview-row-checkout-web").click();
  await expect(page.getByTestId("command-center-workbench")).toBeVisible();
  await expect(page.getByTestId("back-to-projects-btn")).toBeVisible();
  const projectGitReference = page
    .getByRole("navigation", { name: "Sections du projet" })
    .getByRole("group", { name: "Référence Git" });
  await expect(projectGitReference.getByText("Branche : main")).toBeVisible();

  // Header search quick-jump switches directly to another project
  await page.getByTestId("workbench-search-input").fill(server.projectSlug);
  await page.getByTestId(`header-jump-project-${server.projectSlug}`).click();
  await expect(page.getByTestId("bucket-count-triaged")).toHaveText("3");

  // 8. Verify PR/MR Delta scope toggle isolates PR #184 alerts and logout revokes session
  await page.getByTestId("scope-global-btn").click();
  await page.getByTestId("scope-pr-btn").click();
  await page.getByTestId("pr-number-input").fill(String(server.prNumber));
  await page.getByTestId("pr-number-input").press("Enter");
  await expect(page.getByTestId("bucket-count-open")).toHaveText("1");
  await expect(
    page.getByTestId("quality-gate-bar").getByTestId("quality-gate-badge"),
  ).toContainText("FAIL (1 bloquant)");
  await expect(page.getByTestId("scope-pr-btn").getByTestId("quality-gate-badge")).toHaveText(
    "FAIL",
  );
  await page.getByTestId("alerts-table-body").getByRole("row").click();
  await expect(page.getByTestId("inspector-title")).toContainText("PR #184");
  await expect(page.getByText("~ À modifier", { exact: true })).toBeVisible();
  await expect(page.locator('[data-diff-kind="modify"]')).toHaveCount(1);
  await expect(page.locator('[data-diff-kind="removed"]')).toHaveCount(0);

  // Logout clears HttpOnly session cleanly
  await page.getByTestId("logout-button").click();
  await expect(page.getByTestId("login-page")).toBeVisible();

  // 9. Developer RBAC gating: AcceptedRisk disabled by default & Admin navigation hidden
  await page.getByTestId("login-email-input").fill(server.devEmail);
  await page.getByTestId("login-password-input").fill(server.devPassword);
  await page.getByTestId("login-submit-btn").click();
  await expect(page.getByTestId("command-center-workbench")).toBeVisible();
  await expect(page.getByTestId("user-role-badge")).toHaveText("Developer");
  await expect(page.getByTestId("admin-nav-organizations")).toHaveCount(0);
  await expect(page.getByTestId("admin-nav-audit")).toHaveCount(0);

  await page.getByTestId("scope-pr-btn").click();
  await page.getByTestId("pr-number-input").fill(String(server.prNumber));
  await page.getByTestId("pr-number-input").press("Enter");
  await page.getByTestId("alerts-table-body").getByRole("row").click();
  await expect(page.getByTestId("triage-btn-accepted_risk")).toBeDisabled();
  await expect(page.getByTestId("triage-btn-false_positive")).toBeEnabled();

  // 9b. Deep-link query parsing (?org=...&project=...&pr=... and ?org=...&project=...&alert=...)
  await page.goto(
    `${server.baseUrl}/?org=${server.orgSlug}&project=${server.projectSlug}&pr=${server.prNumber}`,
    { waitUntil: "networkidle" },
  );
  await expect(page.getByTestId("command-center-workbench")).toBeVisible();
  await expect(page.getByRole("heading", { name: `Delta PR #${server.prNumber}` })).toBeVisible();
  await expect(inspector).toHaveCount(0);
  expect(new URL(page.url()).searchParams.get("pr")).toBe(String(server.prNumber));
  expect(new URL(page.url()).searchParams.get("project")).toBe(server.projectSlug);

  // Fetch the SCA alert UUID from the live API and open it directly via ?org=&project=&alert=
  // (it was triaged earlier, proving deep links also resolve triaged alerts via bucket expansion!).
  const alertsResp = await page.request.get(
    `${server.baseUrl}/api/v1/organizations/${server.orgSlug}/alerts?project=${server.projectSlug}&bucket=all`,
  );
  expect(alertsResp.ok()).toBe(true);
  const alertsPayload = (await alertsResp.json()) as {
    items: Array<{ id: string; pillar: string; rule_id: string }>;
  };
  const scaAlert = alertsPayload.items.find((a) => a.pillar === "sca");
  expect(scaAlert).toBeDefined();

  const projectUrl = `${server.baseUrl}/?org=${server.orgSlug}&project=${server.projectSlug}`;
  const alertUrl = `${projectUrl}&alert=${scaAlert!.id}`;
  await page.goto(alertUrl, { waitUntil: "networkidle" });
  await expect(page.getByTestId("command-center-workbench")).toBeVisible();
  await expect(gitRefPicker.getByText("Branche : main")).toBeVisible();
  await expect(page.getByTestId("inspector-fixed-version")).toContainText("2.3.1");
  expect(new URL(page.url()).searchParams.get("alert")).toBe(scaAlert!.id);
  await closeInspector.press("Escape");
  await expect(inspector).toHaveCount(0);
  await expect(page).toHaveURL(`${projectUrl}&ref=refs%2Fheads%2Fmain`);

  await test.step("the detail panel can also be closed in a narrow window", async () => {
    await page.setViewportSize({ width: 320, height: 640 });
    await page.goto(alertUrl);
    await expect(closeInspector).toBeInViewport({ ratio: 1 });
    await closeInspector.click();
    await expect(inspector).toHaveCount(0);
    await expect(page.getByTestId("alerts-table-scroll")).toBeInViewport();
  });

  // 10. Final zero-CDN & zero-runtime-error guarantees
  expect(externalRequests).toEqual([]);
  expect(pageErrors).toEqual([]);
});
