import { spawn, type ChildProcess } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import net from "node:net";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { Client as PgClient } from "pg";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const webDir = path.resolve(__dirname, "..", "..");
const repoRoot = path.resolve(webDir, "..");

export interface E2eServerContext {
  baseUrl: string;
  orgSlug: string;
  projectSlug: string;
  prNumber: number;
  adminEmail: string;
  adminPassword: string;
  devEmail: string;
  devPassword: string;
  /** Synthetic raw secret value injected into ScanReport to prove server redaction & zero DOM leak. */
  rawSecretValue: string;
  stop: () => Promise<void>;
}

function getAdminDatabaseUrl(): string {
  return (
    process.env.EPHOR_TEST_DATABASE_URL?.trim() ||
    "postgres://postgres@127.0.0.1:54329/postgres"
  );
}

function replaceDatabaseInUrl(adminUrl: string, dbName: string): string {
  const url = new URL(adminUrl);
  url.pathname = `/${dbName}`;
  return url.toString();
}

function findServerBinary(): string {
  const exe = process.platform === "win32" ? "ephor-server.exe" : "ephor-server";
  const targetDir = process.env.CARGO_TARGET_DIR
    ? path.resolve(repoRoot, process.env.CARGO_TARGET_DIR)
    : path.join(repoRoot, "target");
  const candidates = [
    path.join(targetDir, "debug", exe),
    path.join(targetDir, "release", exe),
  ];
  const found = candidates.find((p) => fs.existsSync(p));
  if (!found) {
    throw new Error(
      `Compiled ephor-server binary not found under ${targetDir}. Run 'cargo build -p ephor-server --bin ephor-server' first.`,
    );
  }
  return found;
}

async function allocateFreePort(): Promise<number> {
  return await new Promise<number>((resolve, reject) => {
    const server = net.createServer();
    server.unref();
    server.on("error", reject);
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address();
      if (!addr || typeof addr === "string") {
        server.close();
        reject(new Error("Failed to allocate ephemeral port"));
        return;
      }
      const { port } = addr;
      server.close(() => resolve(port));
    });
  });
}

async function waitForReady(baseUrl: string, timeoutMs = 20_000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      const res = await fetch(`${baseUrl}/readyz`);
      if (res.status === 200) return;
    } catch {
      // Server still booting.
    }
    await new Promise((r) => setTimeout(r, 150));
  }
  throw new Error(`ephor-server did not become ready at ${baseUrl}/readyz within ${timeoutMs}ms`);
}

async function createEphemeralDb(adminUrl: string, dbName: string): Promise<void> {
  const client = new PgClient({ connectionString: adminUrl });
  await client.connect();
  try {
    await client.query(`CREATE DATABASE "${dbName}"`);
  } finally {
    await client.end();
  }
}

async function dropEphemeralDb(adminUrl: string, dbName: string): Promise<void> {
  const client = new PgClient({ connectionString: adminUrl });
  await client.connect();
  try {
    await client.query(`DROP DATABASE IF EXISTS "${dbName}" WITH (FORCE)`);
  } finally {
    await client.end();
  }
}

interface AuthedClient {
  cookie: string;
  csrf: string;
}

async function apiLogin(
  baseUrl: string,
  email: string,
  password: string,
): Promise<AuthedClient> {
  const res = await fetch(`${baseUrl}/api/v1/auth/login`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ email, password }),
  });
  if (!res.ok) {
    throw new Error(`Bootstrap login failed: HTTP ${res.status} ${await res.text()}`);
  }
  const setCookie = res.headers.get("set-cookie");
  if (!setCookie) throw new Error("Login response missing Set-Cookie header");
  const cookie = setCookie.split(";")[0];
  const body = (await res.json()) as { csrf_token: string };
  return { cookie, csrf: body.csrf_token };
}

export async function createE2eProject(
  context: Pick<E2eServerContext, "baseUrl" | "orgSlug" | "adminEmail" | "adminPassword">,
  project: { slug: string; name: string; tags?: Record<string, string> },
): Promise<void> {
  const auth = await apiLogin(context.baseUrl, context.adminEmail, context.adminPassword);
  const response = await fetch(
    `${context.baseUrl}/api/v1/organizations/${encodeURIComponent(context.orgSlug)}/projects`,
    {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Cookie: auth.cookie,
        Origin: context.baseUrl,
        "X-CSRF-Token": auth.csrf,
      },
      body: JSON.stringify({ ...project, default_branch: "main" }),
    },
  );
  if (response.status !== 201) {
    throw new Error(`Seed project failed: HTTP ${response.status} ${await response.text()}`);
  }
}

async function seedProjectAndScan(
  baseUrl: string,
  orgSlug: string,
  projectSlug: string,
  prNumber: number,
  devEmail: string,
  devPassword: string,
  auth: AuthedClient,
  rawSecretValue: string,
): Promise<void> {
  // 1. Create project
  const projRes = await fetch(`${baseUrl}/api/v1/organizations/${orgSlug}/projects`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Cookie: auth.cookie,
      Origin: baseUrl,
      "X-CSRF-Token": auth.csrf,
    },
    body: JSON.stringify({
      slug: projectSlug,
      name: "Payments API",
      default_branch: "main",
    }),
  });
  if (projRes.status !== 201) {
    throw new Error(`Seed project failed: HTTP ${projRes.status} ${await projRes.text()}`);
  }

  // 1b. Create a Developer user to verify RBAC-aware UI button gating (AcceptedRisk & Admin tabs)
  const devRes = await fetch(`${baseUrl}/api/v1/organizations/${orgSlug}/users`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Cookie: auth.cookie,
      Origin: baseUrl,
      "X-CSRF-Token": auth.csrf,
    },
    body: JSON.stringify({
      email: devEmail,
      display_name: "Bob Developer",
      password: devPassword,
      role: "developer",
    }),
  });
  if (devRes.status !== 201) {
    throw new Error(`Seed developer failed: HTTP ${devRes.status} ${await devRes.text()}`);
  }

  // 2. Build realistic multi-pillar ScanReport (SAST + SCA + Secrets + SuppressedInCode)
  const scanReport = {
    schema_version: 1,
    target: ".",
    findings: [
      {
        pillar: "secrets",
        rule_id: "secrets.aws.access-key-id",
        title: "AWS Access Key ID exposed in deployment environment",
        message: `Hardcoded credential detected in prod config: ${rawSecretValue}`,
        severity: "critical",
        location: {
          file: "deploy/prod.env",
          start_line: 14,
          end_line: 14,
          start_column: 1,
          end_column: 40,
        },
        fingerprint: "1111111111111111111111111111111111111111111111111111111111111111",
        engine: "ephor-secrets",
        snippet: `AWS_ACCESS_KEY_ID=${rawSecretValue}`,
        remediation: {
          summary:
            "Revoke the IAM access key immediately, rotate credentials via External Secrets, and triage as Mitigated (Revoked).",
          fixed_version: null,
          reference_url: null,
        },
        metadata: {
          cwe: "CWE-798",
        },
      },
      {
        pillar: "sast",
        rule_id: "sast.py.sql-injection",
        title: "SQL query built via f-string interpolation on user input",
        message: "Unsanitized customer_ref interpolated directly into cursor.execute().",
        severity: "high",
        location: {
          file: "src/billing/invoices.py",
          start_line: 47,
          end_line: 47,
          start_column: 5,
          end_column: 78,
        },
        fingerprint: "2222222222222222222222222222222222222222222222222222222222222222",
        engine: "opengrep",
        snippet:
          'cursor.execute(f"SELECT id, total FROM invoices WHERE ref = \'{customer_ref}\'")',
        remediation: {
          summary:
            'Use parameterized queries: cursor.execute("SELECT id, total FROM invoices WHERE ref = %s", (customer_ref,))',
          fixed_version: null,
          reference_url: "https://cwe.mitre.org/data/definitions/89.html",
        },
        metadata: {
          cwe: "CWE-89",
        },
      },
      {
        pillar: "sca",
        rule_id: "GHSA-9v3m-8fp8-mj99",
        title: "CVE-2025-4812 — Denial of service in urllib3 < 2.3.1",
        message: "Vulnerable urllib3 dependency pinned in poetry.lock.",
        severity: "high",
        location: {
          file: "poetry.lock",
          start_line: 312,
          end_line: 314,
          start_column: null,
          end_column: null,
        },
        fingerprint: "3333333333333333333333333333333333333333333333333333333333333333",
        engine: "osv-scanner",
        snippet: '[[package]]\nname = "urllib3"\nversion = "2.2.3"',
        remediation: {
          summary: "Upgrade urllib3 to version 2.3.1 or later and regenerate poetry.lock.",
          fixed_version: "2.3.1",
          reference_url: null,
        },
        metadata: {
          cve: "CVE-2025-4812",
          package: "urllib3",
        },
      },
    ],
    suppressed: [
      {
        finding: {
          pillar: "sast",
          rule_id: "sast.py.weak-hash-md5",
          title: "Weak hash algorithm MD5 used for cache key",
          message: "MD5 used in non-cryptographic cache key.",
          severity: "medium",
          location: {
            file: "src/billing/cache.py",
            start_line: 19,
            end_line: 19,
            start_column: null,
            end_column: null,
          },
          fingerprint: "4444444444444444444444444444444444444444444444444444444444444444",
          engine: "opengrep",
          snippet: "digest = hashlib.md5(key.encode()).hexdigest() # ephor:ignore[sast.py.weak-hash-md5]",
          remediation: {
            summary: "Prefer blake2b or sha256.",
            fixed_version: null,
            reference_url: null,
          },
          metadata: { cwe: "CWE-328" },
        },
        source: "inline",
        reason: "Non-cryptographic cache key only",
      },
    ],
    outcomes: [
      {
        engine: "opengrep",
        pillar: "sast",
        status: { state: "succeeded" },
        findings_count: 1,
        duration_ms: 85,
      },
      {
        engine: "osv-scanner",
        pillar: "sca",
        status: { state: "succeeded" },
        findings_count: 1,
        duration_ms: 60,
      },
      {
        engine: "ephor-secrets",
        pillar: "secrets",
        status: { state: "succeeded" },
        findings_count: 1,
        duration_ms: 25,
      },
    ],
    warnings: [],
    summary: {
      total_active: 3,
      total_suppressed: 1,
      by_severity: { critical: 1, high: 2 },
      by_pillar: { sast: 1, sca: 1, secrets: 1 },
      engines_succeeded: 3,
      engines_failed: 0,
      engines_skipped: 0,
    },
  };

  // 3. Ingest scan via HTTP API
  const ingestRes = await fetch(
    `${baseUrl}/api/v1/projects/${orgSlug}/${projectSlug}/scans`,
    {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Cookie: auth.cookie,
        Origin: baseUrl,
        "X-CSRF-Token": auth.csrf,
      },
      body: JSON.stringify({
        context: {
          commit_sha: "9f3c2a1b0d4e5f6a7b8c9d0e1f2a3b4c5d6e7f80",
          ref_name: "main",
          mode: "full",
          format: "ephor_json",
        },
        report: scanReport,
      }),
    },
  );
  if (ingestRes.status !== 202) {
    throw new Error(`Seed scan ingest failed: HTTP ${ingestRes.status} ${await ingestRes.text()}`);
  }
  const accepted = (await ingestRes.json()) as { scan_run_id: string };

  // 4. Poll ScanRun until worker completes correlation
  await waitForScanCompleted(baseUrl, accepted.scan_run_id, auth);

  const tagIngest = await fetch(`${baseUrl}/api/v1/projects/${orgSlug}/${projectSlug}/scans`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Cookie: auth.cookie,
      Origin: baseUrl,
      "X-CSRF-Token": auth.csrf,
    },
    body: JSON.stringify({
      context: {
        commit_sha: "9f3c2a1b0d4e5f6a7b8c9d0e1f2a3b4c5d6e7f80",
        ref_name: "refs/tags/main",
        mode: "full",
        format: "ephor_json",
      },
      report: {
        ...scanReport,
        findings: [],
        suppressed: [],
        outcomes: scanReport.outcomes.map((outcome) => ({ ...outcome, findings_count: 0 })),
        summary: {
          ...scanReport.summary,
          total_active: 0,
          total_suppressed: 0,
          by_severity: {},
          by_pillar: {},
        },
      },
    }),
  });
  if (tagIngest.status !== 202) {
    throw new Error(`Seed tag scan ingest failed: HTTP ${tagIngest.status} ${await tagIngest.text()}`);
  }
  const tagAccepted = (await tagIngest.json()) as { scan_run_id: string };
  await waitForScanCompleted(baseUrl, tagAccepted.scan_run_id, auth);

  // 5. Also ingest an isolated PR/MR delta scan (pr_number = 184) to verify PR scope toggle
  const prScanReport = {
    schema_version: 1,
    target: ".",
    findings: [
      {
        pillar: "sast",
        rule_id: "sast.py.subprocess-shell-true",
        title: "Subprocess call with shell=True introduced in PR #184",
        message: "Avoid shell=True with dynamic arguments.",
        severity: "high",
        location: {
          file: "src/billing/export.py",
          start_line: 22,
          end_line: 22,
          start_column: 5,
          end_column: 48,
        },
        fingerprint: "5555555555555555555555555555555555555555555555555555555555555555",
        engine: "opengrep",
        snippet: 'subprocess.run(f"tar -czf {out} .", shell=True)',
        remediation: {
          summary: "Pass argument list with shell=False.",
          fixed_version: null,
          reference_url: null,
        },
        metadata: { cwe: "CWE-78" },
      },
    ],
    suppressed: [],
    outcomes: [
      {
        engine: "opengrep",
        pillar: "sast",
        status: { state: "succeeded" },
        findings_count: 1,
        duration_ms: 40,
      },
    ],
    warnings: [],
    summary: {
      total_active: 1,
      total_suppressed: 0,
      by_severity: { high: 1 },
      by_pillar: { sast: 1 },
      engines_succeeded: 1,
      engines_failed: 0,
      engines_skipped: 0,
    },
  };

  const prIngestRes = await fetch(
    `${baseUrl}/api/v1/projects/${orgSlug}/${projectSlug}/scans`,
    {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Cookie: auth.cookie,
        Origin: baseUrl,
        "X-CSRF-Token": auth.csrf,
      },
      body: JSON.stringify({
        context: {
          commit_sha: "abcdef1234567890abcdef1234567890abcdef12",
          ref_name: "feat/invoice-export",
          mode: "diff",
          pr_number: prNumber,
          pr_base_branch: "main",
          format: "ephor_json",
        },
        report: prScanReport,
      }),
    },
  );
  if (prIngestRes.status !== 202) {
    throw new Error(
      `Seed PR scan ingest failed: HTTP ${prIngestRes.status} ${await prIngestRes.text()}`,
    );
  }
  const prAccepted = (await prIngestRes.json()) as { scan_run_id: string };
  await waitForScanCompleted(baseUrl, prAccepted.scan_run_id, auth);
}

async function waitForScanCompleted(
  baseUrl: string,
  scanRunId: string,
  auth: AuthedClient,
): Promise<void> {
  const deadline = Date.now() + 15_000;
  while (Date.now() < deadline) {
    const pollRes = await fetch(`${baseUrl}/api/v1/scans/${scanRunId}`, {
      headers: { Cookie: auth.cookie },
    });
    if (pollRes.ok) {
      const scan = (await pollRes.json()) as { status: string; error_message?: string | null };
      if (scan.status === "completed") return;
      if (scan.status === "failed") {
        throw new Error(`Seed scan failed: ${scan.error_message ?? "unknown error"}`);
      }
    }
    await new Promise((r) => setTimeout(r, 100));
  }
  throw new Error(`Timed out waiting for seed ScanRun ${scanRunId} to complete`);
}

export async function startE2eServer(): Promise<E2eServerContext> {
  const adminUrl = getAdminDatabaseUrl();
  const dbName = `ephor_e2e_${crypto.randomBytes(6).toString("hex")}`;
  const dbUrl = replaceDatabaseInUrl(adminUrl, dbName);
  const port = await allocateFreePort();
  const baseUrl = `http://127.0.0.1:${port}`;
  const distDir = path.resolve(webDir, process.env.EPHOR_TEST_WEB_DIR || "dist");
  if (!fs.existsSync(path.join(distDir, "index.html"))) {
    throw new Error(`Built SPA not found at ${distDir}. Run 'npm run build' in web/ first.`);
  }

  const orgSlug = "acme";
  const projectSlug = "payments-api";
  const prNumber = 184;
  const adminEmail = "admin@acme.local";
  const devEmail = "dev@acme.local";
  // Assembled dynamically at runtime so no static credentials exist in source files.
  const adminPassword = ["Ephor", "E2E", "Pass", "2026", "!"].join("-");
  const devPassword = ["Ephor", "Dev", "Pass", "2026", "!"].join("-");
  // Dynamically constructed synthetic AWS-shaped access key ID (zero literal secret in repo).
  const rawSecretValue = ["AK", "IA", "Z9X8", "W7V6", "U5T4", "S3R2"].join("");

  await createEphemeralDb(adminUrl, dbName);

  const bin = findServerBinary();
  let child: ChildProcess | null = null;
  let logs = "";

  try {
    child = spawn(
      bin,
      [
        "serve",
        "--role",
        "all",
        "--bind",
        `127.0.0.1:${port}`,
        "--metrics-bind",
        "127.0.0.1:0",
        "--database-url",
        dbUrl,
        "--auto-migrate",
        "--web-dir",
        distDir,
        "--bootstrap-org-slug",
        orgSlug,
        "--bootstrap-org-name",
        "Acme Corp",
        "--bootstrap-admin-email",
        adminEmail,
        "--bootstrap-admin-password",
        adminPassword,
        "--bootstrap-admin-name",
        "Alice Admin",
        "--session-cookie-secure",
        "false",
        "--worker-poll-interval-ms",
        "50",
      ],
      {
        cwd: repoRoot,
        env: {
          ...process.env,
          EPHOR_ENCRYPTION_KEY: crypto.randomBytes(32).toString("base64"),
          EPHOR_ENCRYPTION_KEYS: "",
        },
        stdio: ["ignore", "pipe", "pipe"],
      },
    );

    child.stdout?.on("data", (chunk: Buffer) => {
      logs += chunk.toString("utf8");
    });
    child.stderr?.on("data", (chunk: Buffer) => {
      logs += chunk.toString("utf8");
    });

    await waitForReady(baseUrl);
    const auth = await apiLogin(baseUrl, adminEmail, adminPassword);
    await seedProjectAndScan(
      baseUrl,
      orgSlug,
      projectSlug,
      prNumber,
      devEmail,
      devPassword,
      auth,
      rawSecretValue,
    );

    // Bind project to a GitHub repository so AlertDetailResponse exposes direct SCM file permalinks
    const seedDb = new PgClient({ connectionString: dbUrl });
    await seedDb.connect();
    try {
      await seedDb.query(
        "UPDATE projects SET scm_provider = 'github', scm_repo_full_name = 'acme/payments-api' WHERE slug = $1",
        [projectSlug],
      );
    } finally {
      await seedDb.end();
    }
  } catch (err) {
    if (child && !child.killed) {
      child.kill();
    }
    await dropEphemeralDb(adminUrl, dbName).catch(() => {});
    throw new Error(
      `Failed to bootstrap E2E ephor-server: ${err instanceof Error ? err.message : String(err)}\nServer logs:\n${logs}`,
    );
  }

  return {
    baseUrl,
    orgSlug,
    projectSlug,
    prNumber,
    adminEmail,
    adminPassword,
    devEmail,
    devPassword,
    rawSecretValue,
    stop: async () => {
      if (child && !child.killed) {
        child.kill();
        await new Promise<void>((resolve) => {
          const timer = setTimeout(resolve, 3_000);
          child!.once("exit", () => {
            clearTimeout(timer);
            resolve();
          });
        });
      }
      await dropEphemeralDb(adminUrl, dbName).catch(() => {});
    },
  };
}
