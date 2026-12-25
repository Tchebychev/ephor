import { expect, test, type Page } from "@playwright/test";

import { startE2eServer, type E2eServerContext } from "./helpers/server-harness";

let server: E2eServerContext;

test.beforeAll(async () => {
  server = await startE2eServer();
});

test.afterAll(async () => {
  if (server) await server.stop();
});

async function login(page: Page) {
  await page.goto(server.baseUrl, { waitUntil: "networkidle" });
  await page.getByTestId("login-email-input").fill(server.adminEmail);
  await page.getByTestId("login-password-input").fill(server.adminPassword);
  await page.getByTestId("login-submit-btn").click();
  await expect(page.getByTestId("command-center-workbench")).toBeVisible();
}

const pkg = (name: string, version: string, extra: Record<string, unknown> = {}) => ({
  name,
  version,
  ...extra,
});

/** payments-api → fastapi → starlette → anyio, and requests → urllib3 (vulnerable, private). */
const graph = {
  manifest: "poetry.lock",
  ecosystem: "PyPI",
  completeness: "complete",
  packages: [
    pkg("payments-api", "1.0.0", { origin: "workspace" }),
    pkg("fastapi", "0.115.0", { origin: "public" }),
    pkg("starlette", "0.41.0", { origin: "public" }),
    pkg("anyio", "4.6.0", { origin: "public" }),
    pkg("requests", "2.32.3", { origin: "public" }),
    pkg("urllib3", "2.2.3", { origin: "private_registry", registry_host: "pypi.acme.local" }),
  ],
  roots: [0],
  edges: [
    [0, 1],
    [1, 2],
    [2, 3],
    [0, 4],
    [4, 5],
  ],
};

async function uploadGraph(page: Page) {
  const scanRunId = await page.evaluate(
    async ({ org, project, graph }) => {
      const me = await (await fetch("/api/v1/auth/me")).json();
      const response = await fetch(`/api/v1/projects/${org}/${project}/scans`, {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-CSRF-Token": me.csrf_token },
        body: JSON.stringify({
          context: {
            commit_sha: "de9e0de9e0de9e0de9e0de9e0de9e0de9e0de9e0",
            ref_name: "main",
            mode: "full",
            format: "ephor_json",
          },
          report: {
            schema_version: 1,
            target: ".",
            findings: [
              {
                pillar: "sca",
                rule_id: "CVE-2025-4812",
                title: "CVE-2025-4812 in urllib3@2.2.3",
                message: "Denial of service",
                severity: "high",
                location: { file: "poetry.lock", start_line: 1 },
                fingerprint: "9".repeat(64),
                engine: "osv-scanner",
                remediation: { summary: "Upgrade urllib3", fixed_version: "2.3.1" },
                metadata: { package: "urllib3", version: "2.2.3", ecosystem: "PyPI" },
              },
            ],
            suppressed: [],
            outcomes: [
              {
                engine: "osv-scanner",
                pillar: "sca",
                status: { state: "succeeded" },
                findings_count: 1,
                duration_ms: 5,
              },
            ],
            warnings: [],
            dependency_graphs: [graph],
            summary: {
              total_active: 1,
              total_suppressed: 0,
              by_severity: { high: 1 },
              by_pillar: { sca: 1 },
              engines_succeeded: 1,
              engines_failed: 0,
              engines_skipped: 0,
            },
          },
        }),
      });
      if (response.status !== 202) throw new Error(`ingest: ${response.status}`);
      return (await response.json()).scan_run_id as string;
    },
    { org: server.orgSlug, project: server.projectSlug, graph },
  );
  await expect
    .poll(async () =>
      page.evaluate(async (id) => (await (await fetch(`/api/v1/scans/${id}`)).json()).status, scanRunId),
    )
    .toBe("completed");
}

test("the dependency tree expands, searches, filters vulnerabilities and opens alerts", async ({
  page,
}) => {
  await login(page);
  await uploadGraph(page);
  await page.goto(`${server.baseUrl}/?org=${server.orgSlug}&project=${server.projectSlug}`);
  const projectHeader = page.getByTestId("command-center-workbench").locator("main > header");
  await expect(projectHeader.getByTestId("project-view-dependencies")).toHaveCount(0);
  const projectNavigation = page.getByRole("navigation", { name: "Sections du projet" });
  await expect(projectNavigation).toBeVisible();
  await projectNavigation.getByTestId("project-view-alerts").click();
  await expect(projectNavigation.getByTestId("project-view-alerts")).toHaveAttribute(
    "aria-pressed",
    "true",
  );
  await expect(page.getByTestId("workbench-filters-section")).toBeVisible();
  await projectNavigation.getByTestId("project-view-dependencies").click();
  await expect(projectNavigation.getByTestId("project-view-dependencies")).toHaveAttribute(
    "aria-pressed",
    "true",
  );

  const tree = page.getByRole("tree", { name: "Arbre des dépendances" });
  const rows = tree.getByRole("treeitem");
  const row = (label: string) => rows.filter({ hasText: label });
  await expect(page.getByTestId("dependency-summary")).toContainText("5 paquet(s) · 1 vulnérable(s)");
  await expect(row("fastapi@0.115.0")).toContainText("direct");
  await expect(row("starlette@0.41.0")).toHaveCount(0);

  // Keyboard navigation follows the WAI-ARIA tree pattern.
  await row("poetry.lock").focus();
  await page.keyboard.press("ArrowDown");
  await page.keyboard.press("ArrowDown");
  await expect(row("fastapi@0.115.0")).toBeFocused();
  await page.keyboard.press("ArrowRight");
  await expect(row("starlette@0.41.0")).toHaveAttribute("aria-level", "4");
  await page.keyboard.press("ArrowLeft");
  await expect(row("starlette@0.41.0")).toHaveCount(0);

  await page.getByTestId("dependency-search").fill("anyio");
  await expect(row("anyio@4.6.0")).toBeVisible();
  await expect(row("requests@2.32.3")).toHaveCount(0);
  await page.getByTestId("dependency-search").fill("");

  await page.getByTestId("dependency-vulnerable-only").check();
  await expect(row("urllib3@2.2.3")).toContainText("privé");
  await expect(row("fastapi@0.115.0")).toHaveCount(0);

  await row("urllib3@2.2.3").click();
  await expect(page.getByTestId("dependency-paths")).toContainText(
    "requests@2.32.3 › urllib3@2.2.3",
  );
  const alertInspector = page.getByTestId("alert-inspector");
  await expect(alertInspector).toContainText("CVE-2025-4812");
  await expect(alertInspector.getByTestId("inspector-remediation-card")).toContainText(
    "Upgrade urllib3",
  );
  await expect(alertInspector.getByTestId("inspector-fixed-version")).toContainText("2.3.1");
  await page.getByTestId("dependency-open-alert").click();
  await expect(alertInspector).toContainText("CVE-2025-4812");

  await page.getByTestId("dependency-vulnerable-only").uncheck();
  await expect(row("fastapi@0.115.0")).toBeVisible();
  await row("fastapi@0.115.0").click();
  await expect(alertInspector).toHaveCount(0);
  await expect(page.getByTestId("dependency-details")).toContainText("fastapi@0.115.0");
  await page.getByTestId("dependency-vulnerable-only").check();

  await page.setViewportSize({ width: 320, height: 640 });
  await expect(projectNavigation).toBeVisible();
  await expect(projectNavigation.getByTestId("project-view-dependencies")).toBeVisible();
  await expect(projectNavigation.getByTestId("project-view-server-scans")).toBeVisible();
  await expect(row("urllib3@2.2.3")).toBeVisible();
});

test("project section links are shareable and restored after login", async ({ page }) => {
  await login(page);
  await page.goto(
    `${server.baseUrl}/?org=${server.orgSlug}&project=${server.projectSlug}`,
  );
  const navigation = page.getByRole("navigation", { name: "Sections du projet" });
  await expect(navigation).toBeVisible();

  for (const section of ["dependencies", "server-scans", "git-references"] as const) {
    await navigation.getByTestId(`project-view-${section}`).click();
    const sharedUrl = new URL(page.url());
    expect(sharedUrl.searchParams.get("section")).toBe(section);

    await page.context().clearCookies();
    await page.goto(sharedUrl.toString());
    await page.getByTestId("login-email-input").fill(server.adminEmail);
    await page.getByTestId("login-password-input").fill(server.adminPassword);
    await page.getByTestId("login-submit-btn").click();

    await expect(page.getByTestId("command-center-workbench")).toBeVisible();
    await expect(
      page
        .getByRole("navigation", { name: "Sections du projet" })
        .getByTestId(`project-view-${section}`),
    ).toHaveAttribute("aria-pressed", "true");
  }
});

test("an administrator configures a private registry without ever reading its password", async ({
  page,
}) => {
  await login(page);
  await page.getByTestId("admin-nav-registries").click();
  const tab = page.getByTestId("registries-tab");
  await expect(tab.getByTestId("registry-resolution-toggle")).not.toBeChecked();

  await tab.getByTestId("add-registry-btn").click();
  const modal = page.getByTestId("registry-editor-modal");
  await modal.getByTestId("registry-name-input").fill("corp");
  await modal.getByTestId("registry-url-input").fill("https://127.0.0.1:1/maven/");
  await modal.getByTestId("save-registry-btn").click();
  await expect(modal.getByTestId("registry-editor-error")).toContainText("blocked");

  const password = ["registry", "pass", "2026"].join("-");
  await modal.getByTestId("registry-url-input").fill("https://nexus.acme.example/maven/");
  await modal.getByTestId("registry-username-input").fill("ci");
  await modal.getByTestId("registry-password-input").fill(password);
  await modal.getByTestId("save-registry-btn").click();
  await expect(tab.getByTestId("registry-details-corp")).toContainText("Authentifié");
  await expect(page.locator("body")).not.toContainText(password);

  await tab.getByTestId("edit-registry-corp").click();
  await modal.getByTestId("registry-url-input").fill("https://other.acme.example/maven/");
  await modal.getByTestId("save-registry-btn").click();
  await expect(modal.getByTestId("registry-editor-error")).toContainText("password");
  await modal.getByRole("button", { name: "Annuler" }).click();

  await tab.getByTestId("registry-resolution-toggle").check();
  await expect(tab.getByTestId("registry-resolution-toggle")).toBeChecked();

  await tab.getByTestId("delete-registry-corp").click();
  await page.getByTestId("confirm-dialog-confirm").click();
  await expect(tab.getByTestId("registry-feedback")).toContainText("supprimé");
});
