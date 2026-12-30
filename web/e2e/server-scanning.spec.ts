import { generateKeyPairSync } from "node:crypto";
import { expect, test, type Page, type Route } from "@playwright/test";

import { startE2eServer, type E2eServerContext } from "./helpers/server-harness";

let server: E2eServerContext;

test.beforeAll(async () => {
  server = await startE2eServer();
});

test.afterAll(async () => {
  await server?.stop();
});

async function login(page: Page, path: string, email: string, password: string) {
  await page.goto(`${server.baseUrl}${path}`);
  await page.getByTestId("login-email-input").fill(email);
  await page.getByTestId("login-password-input").fill(password);
  await page.getByTestId("login-submit-btn").click();
}

test("PR/MR Delta scope is no longer available", async ({ page }) => {
  await login(
    page,
    `/?org=${server.orgSlug}&pr=42`,
    server.adminEmail,
    server.adminPassword,
  );

  await expect(page.getByTestId("command-center-workbench")).toBeVisible();
  await expect(page.getByTestId("scope-pr-btn")).toHaveCount(0);
  await expect(page.getByTestId("pr-number-input")).toHaveCount(0);
  await expect(page.locator("body")).not.toContainText("Delta PR / MR");
});

test("Server scanning UI: post-import checkbox, manual ScanJob trigger/cancel, cron ScanSchedule preview/CRUD & RBAC", async ({
  page,
}) => {
  await page.addInitScript(() => {
    class TestEventSource extends EventTarget {
      static readonly CONNECTING = 0;
      static readonly OPEN = 1;
      static readonly CLOSED = 2;
      readyState = TestEventSource.CONNECTING;

      constructor(url: string) {
        super();
        const scanJobId = String(url).match(/scan-jobs\/([^/]+)\/logs/)?.[1] ?? "test-job";
        const entries = [
          {
            id: "900001",
            scan_job_id: scanJobId,
            created_at: "2026-12-27T22:00:00.000Z",
            level: "info",
            message: "Analyse serveur ajoutée à la file.",
          },
          {
            id: "900002",
            scan_job_id: scanJobId,
            created_at: "2026-12-27T22:00:01.000Z",
            level: "warning",
            message: "Avertissement de test.",
          },
          {
            id: "900003",
            scan_job_id: scanJobId,
            created_at: "2026-12-27T22:00:02.000Z",
            level: "error",
            message: "Erreur de test.",
          },
        ];

        window.setTimeout(() => {
          this.readyState = TestEventSource.OPEN;
          this.dispatchEvent(new Event("open"));
          for (const entry of entries) {
            this.dispatchEvent(new MessageEvent("log", { data: JSON.stringify(entry) }));
          }
        }, 0);
      }

      close() {
        this.readyState = TestEventSource.CLOSED;
      }
    }

    Object.defineProperty(window, "EventSource", {
      configurable: true,
      writable: true,
      value: TestEventSource,
    });
  });

  // 1. Login as Admin, configure a GitHub installation with server_scan_enabled = true via API,
  //    and mock remote repo browse so guided import UI shows the initial-scan checkbox.
  await login(page, "/admin/github", server.adminEmail, server.adminPassword);
  await expect(page.getByTestId("admin-page")).toBeVisible();

  const { privateKey } = generateKeyPairSync("rsa", {
    modulusLength: 2048,
    privateKeyEncoding: { type: "pkcs1", format: "pem" },
    publicKeyEncoding: { type: "spki", format: "pem" },
  });

  // Fetch CSRF from /api/v1/auth/me cookie-authed request context via page.evaluate.
  const inst = await page.evaluate(
    async ({ orgSlug, pem }) => {
      const meResp = await fetch("/api/v1/auth/me", { credentials: "include" });
      const me = (await meResp.json()) as { csrf_token: string };
      const resp = await fetch(`/api/v1/organizations/${orgSlug}/integrations/github`, {
        method: "POST",
        credentials: "include",
        headers: {
          "Content-Type": "application/json",
          "X-CSRF-Token": me.csrf_token,
        },
        body: JSON.stringify({
          name: "E2E Server Scan App",
          app_id: 9001,
          installation_id: 9002,
          api_base_url: "https://api.github.com",
          private_key_pem: pem,
          oidc_audience: window.location.origin,
          server_scan_enabled: true,
          verify_connection: false,
        }),
      });
      if (!resp.ok) throw new Error(`Create installation failed: ${resp.status}`);
      return (await resp.json()) as { id: string };
    },
    { orgSlug: server.orgSlug, pem: privateKey },
  );

  await page.route(
    new RegExp(`/integrations/github/${inst.id}/repositories$`),
    (route) =>
      route.fulfill({
        json: [
          {
            repository_id: 55101,
            repository_owner_id: 77,
            full_name: "acme/payments-api",
            name: "payments-api",
            owner_login: "acme",
            default_branch: "main",
            private: true,
            html_url: "https://github.com/acme/payments-api",
            already_imported: false,
            linked_project_slug: null,
          },
        ],
      }),
  );

  await page.reload();
  await expect(page.getByTestId("admin-page")).toBeVisible();
  await expect(page.getByTestId(`gh-server-scan-badge-${inst.id}`)).toContainText(
    "Analyse serveur active",
  );
  const browseProjectsButton = page.getByTestId(`open-github-projects-${inst.id}`);
  await expect(browseProjectsButton).toHaveText("Parcourir les projets");
  await browseProjectsButton.click();
  await expect(page.getByTestId("github-project-import-dialog")).toBeVisible();
  const initialScanCheckbox = page.getByTestId("gh-import-initial-scan");
  await expect(initialScanCheckbox).toBeVisible();
  await expect(initialScanCheckbox).toBeChecked();

  // Import the repo with initial scan enabled -> creates project + initial queued ScanJob.
  const importCard = page.getByTestId("gh-repo-import-card");
  await expect(importCard.locator('input[aria-label^="Slug Ephor"]')).toHaveCount(0);
  await importCard.locator('tbody input[type="checkbox"]').first().check();
  const importDone = page.waitForResponse(
    (res) =>
      res.url().endsWith(`/integrations/github/${inst.id}/import`) &&
      res.request().method() === "POST",
  );
  await page.getByTestId("gh-import-selected-btn").click();
  const importResp = await importDone;
  expect(importResp.status()).toBe(201);
  expect(importResp.request().postDataJSON()).toMatchObject({ trigger_initial_scan: true });
  const importJson = (await importResp.json()) as {
    imported: Array<{ project_slug: string }>;
    scan_job_ids: string[];
  };
  expect(importJson.scan_job_ids.length).toBe(1);
  expect(importJson.imported[0].project_slug).toBe("payments-api-2");
  const initJobId = importJson.scan_job_ids[0];

  const referenceInventory = {
    items: [
      {
        git_ref: "refs/heads/main",
        name: "main",
        kind: "branch",
        last_activity_at: "2026-12-24T00:14:00Z",
        last_scanned_at: null,
        scan_status: "never",
      },
      {
        git_ref: "refs/heads/feature/checkout",
        name: "feature/checkout",
        kind: "branch",
        last_activity_at: "2026-12-23T21:10:00Z",
        last_scanned_at: null,
        scan_status: "queued",
      },
      {
        git_ref: "refs/tags/v1.0.0",
        name: "v1.0.0",
        kind: "tag",
        last_activity_at: null,
        last_scanned_at: "2026-12-22T21:10:00Z",
        scan_status: "scanned",
      },
      ...Array.from({ length: 25 }, (_, index) => {
        const name = `feature/bulk-${String(index + 1).padStart(2, "0")}`;
        return {
          git_ref: `refs/heads/${name}`,
          name,
          kind: "branch",
          last_activity_at: "2026-12-20T14:32:00Z",
          last_scanned_at: null,
          scan_status: "never",
        };
      }),
    ],
    total: 28,
    default_ref: "refs/heads/main",
  };
  await page.route("**/refs/inventory", (route) => route.fulfill({ json: referenceInventory }));

  // 2. Navigate to the imported project's workbench -> verify ScanJobs panel, cancel initial job,
  //    then trigger a manual ScanJob with custom pillars.
  await page.goto(`${server.baseUrl}/?project=payments-api-2`);
  await expect(page.getByTestId("project-scan-jobs-panel")).toHaveCount(0);
  const projectSections = page.getByRole("navigation", { name: "Sections du projet" });
  const gitReferencesSection = projectSections.getByTestId("project-view-git-references");
  await expect(gitReferencesSection).toBeVisible();
  await expect(gitReferencesSection).toContainText("Références Git");
  await projectSections.getByTestId("project-view-server-scans").click();
  await expect(page.getByTestId("project-scan-jobs-panel")).toBeVisible();
  await expect(page.getByTestId("trigger-server-scan-btn")).toHaveCount(0);
  await expect(page.getByTestId("scan-job-submit-btn")).toHaveText("Lancer l’analyse");

  const initialRow = page.getByTestId(`scan-job-row-${initJobId}`);
  await expect(initialRow).toBeVisible();
  await expect(initialRow).toContainText("Import");
  await expect(initialRow).toContainText("En file");
  const scanJobBranchSelector = page.getByTestId("scan-job-ref-name-input");
  expect(await scanJobBranchSelector.evaluate((element) => element.tagName)).toBe("SELECT");
  await expect(scanJobBranchSelector).toHaveValue("main");

  // Cancel via ConfirmDialog.
  const cancelScanJobButton = page.getByTestId(`cancel-scan-job-${initJobId}`);
  await expect(cancelScanJobButton.locator("svg")).toHaveClass(/lucide-x/);
  await cancelScanJobButton.click();
  const dialog = page.getByRole("alertdialog");
  await expect(dialog).toBeVisible();
  await dialog.getByTestId("confirm-dialog-confirm").click();
  await expect(initialRow).toContainText("Annulé");

  // Trigger manual ScanJob with SAST + Secrets only on tag `v1.0.0`.
  await page.getByTestId("scan-job-ref-kind-select").selectOption("tag");
  await page.getByTestId("scan-job-ref-name-input").fill("v1.0.0");
  await page.getByTestId("scan-job-pillar-sca").uncheck();
  const triggerDone = page.waitForResponse(
    (res) =>
      res.url().endsWith("/projects/payments-api-2/scan-jobs") &&
      res.request().method() === "POST",
  );
  await page.getByTestId("scan-job-submit-btn").click();
  const triggerResp = await triggerDone;
  expect(triggerResp.status()).toBe(202);
  expect(triggerResp.request().postDataJSON()).toMatchObject({
    ref_kind: "tag",
    ref_name: "v1.0.0",
    pillars: ["sast", "secrets"],
  });
  const manualJob = (await triggerResp.json()) as { id: string };
  const manualJobRow = page.getByTestId(`scan-job-row-${manualJob.id}`);
  await expect(manualJobRow).toBeVisible();
  const openLogsButton = page.getByTestId(`scan-job-logs-${manualJob.id}`);
  await expect(openLogsButton).toBeVisible();
  let visibleJobStatus: "running" | "succeeded" = "running";
  const scanJobsListRoute = /\/projects\/payments-api-2\/scan-jobs(?:\?.*)?$/;
  await page.route(scanJobsListRoute, async (route) => {
    if (route.request().method() !== "GET") {
      await route.continue();
      return;
    }

    const response = await route.fetch();
    const scanJobs = (await response.json()) as Array<{ id: string; status: string }>;
    await route.fulfill({
      response,
      json: scanJobs.map((scanJob) =>
        scanJob.id === manualJob.id ? { ...scanJob, status: visibleJobStatus } : scanJob,
      ),
    });
  });
  const refreshJobsButton = page.getByRole("button", { name: "Actualiser" });
  await expect(refreshJobsButton).toBeEnabled();
  await refreshJobsButton.click();
  await expect(manualJobRow).toContainText("En cours");
  await openLogsButton.click();
  const logsDialog = page.getByTestId("scan-job-logs-dialog");
  await expect(logsDialog).toBeVisible();
  await expect(logsDialog).toHaveClass(/cc-scan-job-logs-drawer/);
  await expect(logsDialog.getByTestId("scan-job-logs-compact-stream")).toBeVisible();
  await expect(logsDialog).not.toContainText("LIVE OUTPUT");
  const jobStatus = logsDialog.getByTestId("scan-job-status");
  await expect(jobStatus).toBeVisible();
  await expect(jobStatus).toHaveClass(/cc-scan-job-logs-job-status/);
  await expect(jobStatus).toContainText("En cours");
  const progressLine = logsDialog.getByTestId("scan-job-progress-line");
  await expect(progressLine).toBeVisible();
  await expect(progressLine).toContainText("Analyse en cours");
  await expect(logsDialog.getByTestId("scan-job-logs-connection")).toContainText(
    /Flux en direct|Flux terminé|Connexion au flux|Reconnexion du flux/,
  );
  await expect(logsDialog).toContainText("Analyse serveur ajoutée à la file.");
  await expect(logsDialog).not.toContainText(/lecture seule/i);
  const warningLogLevel = logsDialog.locator(
    '.cc-scan-job-logs-compact-entry[data-level="warning"] .cc-scan-job-log-level',
  );
  const errorLogLevel = logsDialog.locator(
    '.cc-scan-job-logs-compact-entry[data-level="error"] .cc-scan-job-log-level',
  );
  await expect(logsDialog.getByTestId("scan-job-log-entry").first()).toContainText("INFO");
  await expect(warningLogLevel).toHaveText("WARN");
  await expect(warningLogLevel).toHaveCSS("color", "rgb(251, 191, 36)");
  await expect(errorLogLevel).toHaveText("ERROR");
  await expect(errorLogLevel).toHaveCSS("color", "rgb(251, 113, 133)");
  await expect(logsDialog.getByTestId("scan-job-log-line-number")).toHaveCount(0);
  await expect(logsDialog.locator("input, textarea, [contenteditable='true']")).toHaveCount(0);
  await page.setViewportSize({ width: 320, height: 700 });
  const drawerFits = await logsDialog.evaluate((element) => {
    const drawer = element as HTMLElement;
    return drawer.scrollWidth <= drawer.clientWidth && drawer.clientWidth <= 320;
  });
  expect(drawerFits).toBe(true);
  await page.setViewportSize({ width: 1440, height: 900 });
  visibleJobStatus = "succeeded";
  await expect(jobStatus).toContainText("Terminé");
  await expect(progressLine).toHaveCount(0);
  await page.keyboard.press("Escape");
  await expect(logsDialog).toBeHidden();
  await expect(openLogsButton).toBeFocused();

  await gitReferencesSection.click();
  await expect(page.getByTestId("git-reference-inventory-table")).toBeVisible();
  await expect(page.getByRole("heading", { name: "Références Git", level: 2 })).toBeVisible();
  await expect(page.getByTestId("git-reference-inventory-summary")).toContainText("28 références");
  await expect(page.getByTestId("git-reference-inventory-search")).toBeVisible();
  await expect(page.getByTestId("git-reference-inventory-filter")).toBeVisible();
  await expect(page.getByRole("columnheader", { name: "Dernière analyse" })).toBeVisible();
  await expect(page.getByRole("columnheader", { name: "Dernière activité" })).toBeVisible();
  await expect(page.getByTestId("reference-activity-branch-main")).toContainText("24/12/2026");
  await expect(page.getByTestId("reference-activity-tag-v1.0.0")).toHaveText("—");
  await expect(page.getByTestId("git-reference-row-branch-main")).toHaveAttribute("data-active", "true");
  await expect(page.getByTestId("select-git-reference-branch-main")).toHaveAttribute(
    "aria-pressed",
    "true",
  );
  await expect(page.getByTestId("scan-reference-tag-v1.0.0")).toContainText("Relancer");
  await expect(page.getByTestId("scan-reference-branch-feature/checkout")).toBeDisabled();

  const inventoryScroll = page.locator(".cc-git-reference-inventory-table-wrap");
  await inventoryScroll.hover();
  await page.mouse.wheel(0, 900);
  await expect
    .poll(() => inventoryScroll.evaluate((element) => (element as HTMLElement).scrollTop))
    .toBeGreaterThan(0);
  await inventoryScroll.evaluate((element) => {
    (element as HTMLElement).scrollTop = 0;
  });

  const inventorySearch = page.getByTestId("git-reference-inventory-search");
  await inventorySearch.fill("feature/checkout");
  await expect(page.getByTestId("git-reference-row-branch-feature/checkout")).toBeVisible();
  await expect(page.getByTestId("git-reference-row-branch-main")).toHaveCount(0);
  await inventorySearch.clear();
  await page.getByTestId("git-reference-inventory-filter").selectOption("never");
  await expect(page.getByTestId("git-reference-row-branch-main")).toBeVisible();
  await expect(page.getByTestId("git-reference-row-branch-feature/checkout")).toHaveCount(0);
  await page.getByTestId("git-reference-inventory-filter").selectOption("all");
  await page.getByTestId("select-git-reference-branch-feature/checkout").click();
  await expect(page.getByTestId("git-reference-row-branch-feature/checkout")).toHaveAttribute(
    "data-active",
    "true",
  );

  let inventoryScanRequests = 0;
  page.on("request", (request) => {
    if (
      request.method() === "POST" &&
      request.url().endsWith("/projects/payments-api-2/scan-jobs")
    ) {
      inventoryScanRequests += 1;
    }
  });
  const scanMainButton = page.getByTestId("scan-reference-branch-main");
  await scanMainButton.click();
  const inventoryConfirmDialog = page.getByRole("alertdialog");
  await expect(inventoryConfirmDialog).toBeVisible();
  await expect(inventoryConfirmDialog).toContainText("refs/heads/main");
  await inventoryConfirmDialog.getByTestId("confirm-dialog-cancel").click();
  expect(inventoryScanRequests).toBe(0);

  const inventoryScanResponse = page.waitForResponse(
    (response) =>
      response.url().endsWith("/projects/payments-api-2/scan-jobs") &&
      response.request().method() === "POST",
  );
  await scanMainButton.click();
  await page.getByRole("alertdialog").getByTestId("confirm-dialog-confirm").click();
  const inventoryScanResp = await inventoryScanResponse;
  expect(inventoryScanResp.status()).toBe(202);
  expect(inventoryScanResp.request().postDataJSON()).toMatchObject({
    ref_kind: "branch",
    ref_name: "main",
    pillars: ["sast", "sca", "secrets"],
  });
  expect(inventoryScanRequests).toBe(1);

  // 3. Switch to Planifications (Cron) tab -> verify default UTC, test < 1h validation, preview, CRUD (incl. edit + pillars) & delete confirm.
  const schedulesTab = page.getByTestId("project-scan-schedules-tab");
  await projectSections.getByTestId("project-view-server-scans").click();
  const jobsTab = page.getByTestId("project-scan-jobs-tab");
  await schedulesTab.click();
  await schedulesTab.focus();
  await page.keyboard.press("ArrowLeft");
  await expect(jobsTab).toBeFocused();
  await expect(jobsTab).toHaveAttribute("aria-selected", "false");
  await page.keyboard.press("Enter");
  await expect(jobsTab).toHaveAttribute("aria-selected", "true");
  await schedulesTab.click();
  await expect(page.getByTestId("create-scan-schedule-form")).toBeVisible();
  await expect(page.getByTestId("schedule-timezone-input")).toHaveValue("UTC");

  await page.getByTestId("schedule-cron-input").fill("*/5 * * * *");
  await page.getByTestId("schedule-preview-btn").click();
  await expect(page.getByTestId("schedule-feedback")).toContainText("1 heure");

  await page.getByTestId("cron-preset-0___6______").click();
  await expect(page.getByTestId("schedule-cron-input")).toHaveValue("0 */6 * * *");
  await page.getByTestId("schedule-preview-btn").click();
  await expect(page.getByTestId("schedule-preview-list")).toBeVisible();

  const createSched = page.waitForResponse(
    (res) =>
      res.url().endsWith("/projects/payments-api-2/scan-schedules") &&
      res.request().method() === "POST",
  );
  await page.getByTestId("schedule-create-btn").click();
  const createdSchedResp = await createSched;
  expect(createdSchedResp.status()).toBe(201);
  const sched = (await createdSchedResp.json()) as { id: string };

  const schedRow = page.getByTestId(`scan-schedule-row-${sched.id}`);
  await expect(schedRow).toContainText("0 */6 * * *");
  await expect(schedRow).toContainText("UTC");
  await expect(schedRow).toContainText("Active");

  // Edit schedule: update cron, timezone, and pillars (disable SCA).
  await page.getByTestId(`edit-schedule-${sched.id}`).click();
  await page.getByTestId("schedule-cron-input").fill("0 4 * * *");
  await page.getByTestId("schedule-timezone-input").fill("Europe/Paris");
  await page.getByTestId("schedule-pillar-sca").uncheck();
  const updateSched = page.waitForResponse(
    (res) =>
      res.url().endsWith(`/projects/payments-api-2/scan-schedules/${sched.id}`) &&
      res.request().method() === "PUT",
  );
  await page.getByTestId("schedule-save-btn").click();
  const updatedSchedResp = await updateSched;
  expect(updatedSchedResp.status()).toBe(200);
  await expect(schedRow).toContainText("0 4 * * *");
  await expect(schedRow).toContainText("Europe/Paris");
  await expect(schedRow).toContainText("sast, secrets");

  await page.getByTestId(`toggle-schedule-${sched.id}`).click();
  await expect(schedRow).toContainText("En pause");

  // 4. Verify Developer RBAC in a separate browser context: sees schedules read-only, no create/delete form.
  const devContext = await page.context().browser()!.newContext();
  const devPage = await devContext.newPage();
  try {
    await login(devPage, "/?project=payments-api-2", server.devEmail, server.devPassword);
    await devPage
      .getByRole("navigation", { name: "Sections du projet" })
      .getByTestId("project-view-server-scans")
      .click();
    await expect(devPage.getByTestId("project-scan-jobs-panel")).toBeVisible();
    await expect(devPage.getByTestId("trigger-server-scan-btn")).toHaveCount(0);
    await expect(devPage.getByTestId("scan-job-submit-btn")).toHaveText("Lancer l’analyse");
    await devPage.getByTestId("project-scan-schedules-tab").click();
    await expect(devPage.getByTestId(`scan-schedule-row-${sched.id}`)).toBeVisible();
    await expect(devPage.getByTestId("create-scan-schedule-form")).toHaveCount(0);
  } finally {
    await devContext.close();
  }

  // Delete schedule with ConfirmDialog as Admin.
  await page.getByTestId(`delete-schedule-${sched.id}`).click();
  await expect(dialog).toBeVisible();
  await dialog.getByTestId("confirm-dialog-confirm").click();
  await expect(schedRow).toHaveCount(0);

  await page.getByTestId("project-scan-jobs-tab").click();
  await expect(manualJobRow).toContainText("Réussi");
  await expect(manualJobRow.getByRole("button", { name: "Voir les alertes" })).toHaveCount(0);
  await expect(manualJobRow).toContainText("sast, secrets");
  await page.unroute(scanJobsListRoute);
});

test("Admin sees scanner capacity and active ScanJobs in Administration", async ({
  page,
}) => {
  const jobsUrl = `/api/v1/organizations/${encodeURIComponent(server.orgSlug)}/scan-jobs`;
  await page.route(`**${jobsUrl}?*`, (route) =>
    route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({
        scanner_worker_pool: {
          active_slots: 1,
          waiting_slots: 1,
          total_slots: 2,
        },
        items: [
          {
            job: {
              id: "c37a6888-608f-47b6-a93d-e342e3aa623d",
              organization_id: "a0b7b188-ec9b-42da-a00d-c06f944bf05a",
              project_id: "b0b7b188-ec9b-42da-a00d-c06f944bf05b",
              schedule_id: null,
              trigger_kind: "manual",
              ref_kind: "branch",
              ref_short_name: "main",
              git_ref: "refs/heads/main",
              requested_pillars: ["sast", "sca", "secrets"],
              status: "running",
              requested_by: null,
              resolved_commit_sha: null,
              scan_run_id: null,
              cancel_requested_at: null,
              error_message: null,
              started_at: new Date().toISOString(),
              finished_at: null,
              created_at: new Date().toISOString(),
              updated_at: new Date().toISOString(),
            },
            project_slug: server.projectSlug,
            project_name: "Payments API",
          },
        ],
        limit: 100,
        offset: 0,
        has_more: false,
      }),
    }),
  );

  await login(page, "/", server.adminEmail, server.adminPassword);
  await expect(page.getByTestId("command-center-workbench")).toBeVisible();
  await expect(page.getByTestId("scope-org-scan-jobs-btn")).toHaveCount(0);
  const scanJobsTab = page.getByTestId("admin-nav-scan-jobs");
  await expect(scanJobsTab).toBeVisible();
  await scanJobsTab.click();

  await expect(page.getByTestId("scanner-operations-tab")).toBeVisible();
  await expect(page.getByTestId("scanner-active-worker-slots")).toHaveText("1");
  await expect(page.getByTestId("scanner-waiting-worker-slots")).toHaveText("1");
  await expect(page.getByTestId("scanner-total-worker-slots")).toHaveText("2");
  await expect(page.getByText("Slots actifs", { exact: true })).toBeVisible();
  await expect(page.getByText("Slots en attente", { exact: true })).toBeVisible();
  await expect(page.getByText("Slots totaux", { exact: true })).toBeVisible();
  await expect(page.getByTestId("scanner-worker-scanner-worker-1")).toHaveCount(0);
  await expect(page.getByTestId(`org-scan-job-${server.projectSlug}`)).toContainText(
    "Payments API",
  );
  await expect(page.getByTestId(`org-scan-job-${server.projectSlug}`)).toContainText("En cours");
});

test("Organization ScanJobs empty state uses compact typography", async ({ page }) => {
  const jobsUrl = `/api/v1/organizations/${encodeURIComponent(server.orgSlug)}/scan-jobs`;
  await page.route(`**${jobsUrl}?*`, (route) =>
    route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({
        scanner_worker_pool: {
          active_slots: 0,
          waiting_slots: 2,
          total_slots: 2,
        },
        items: [],
        limit: 100,
        offset: 0,
        has_more: false,
      }),
    }),
  );

  await login(page, "/", server.adminEmail, server.adminPassword);
  await expect(page.getByTestId("command-center-workbench")).toBeVisible();
  await page.getByTestId("admin-nav-scan-jobs").click();

  const emptyState = page.getByText("Aucune analyse serveur en attente ou en cours.", {
    exact: true,
  });
  await expect(emptyState).toBeVisible();
  await expect(page.getByTestId("scanner-active-worker-slots")).toHaveText("0");
  await expect(page.getByTestId("scanner-waiting-worker-slots")).toHaveText("2");
  await expect(page.getByTestId("scanner-total-worker-slots")).toHaveText("2");
  expect(await emptyState.evaluate((element) => getComputedStyle(element).fontSize)).toBe("12px");
});

test("Project Admin without Organization Admin role cannot see ScanJobs", async ({ page }) => {
  const projectAdminRole = async (route: Route) => {
    const response = await route.fetch();
    if (!response.ok()) {
      await route.fulfill({ response });
      return;
    }
    const body = (await response.json()) as {
      organization_roles: Array<{
        organization_id: string;
        organization_slug: string;
        role: string;
      }>;
      project_roles: unknown[];
    };
    body.organization_roles = body.organization_roles.map((grant) => ({
      ...grant,
      role: "security_lead",
    }));
    body.project_roles = [
      {
        organization_slug: server.orgSlug,
        project_id: "00000000-0000-0000-0000-000000000001",
        project_slug: server.projectSlug,
        role: "admin",
      },
    ];
    await route.fulfill({ response, body: JSON.stringify(body) });
  };
  await page.route("**/api/v1/auth/login", projectAdminRole);
  await page.route("**/api/v1/auth/me", projectAdminRole);

  await login(page, "/admin/scan-jobs", server.adminEmail, server.adminPassword);
  await expect(page.getByTestId("admin-page")).toBeVisible();
  await expect(page.getByTestId("admin-nav-scan-jobs")).toHaveCount(0);
  await expect(page.getByTestId("scanner-operations-tab")).toHaveCount(0);
});
