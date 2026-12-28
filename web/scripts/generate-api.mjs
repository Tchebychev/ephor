import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const webDir = path.resolve(__dirname, "..");
const repoRoot = path.resolve(webDir, "..");
const schemaJsonPath = path.join(webDir, ".openapi-export.json");
const outputPath = path.join(webDir, "src", "api", "schema.d.ts");

function findServerBinary() {
  const exe = process.platform === "win32" ? "ephor-server.exe" : "ephor-server";
  const configuredTargetDir = process.env.CARGO_TARGET_DIR?.trim();
  const targetDir = configuredTargetDir
    ? path.resolve(repoRoot, configuredTargetDir)
    : path.join(repoRoot, "target");
  const candidates = [
    path.join(targetDir, "debug", exe),
    path.join(targetDir, "release", exe),
  ];
  return candidates.find((p) => fs.existsSync(p)) ?? null;
}

async function exportOpenApiJson() {
  const remoteUrl = process.env.EPHOR_OPENAPI_URL;
  if (remoteUrl) {
    const resp = await fetch(remoteUrl);
    if (!resp.ok) {
      throw new Error(`Failed to fetch OpenAPI JSON from ${remoteUrl}: HTTP ${resp.status}`);
    }
    const text = await resp.text();
    fs.writeFileSync(schemaJsonPath, text, "utf8");
    return;
  }

  const bin = findServerBinary();
  if (bin) {
    execFileSync(bin, ["openapi", "--output", schemaJsonPath], {
      cwd: repoRoot,
      stdio: "inherit",
    });
    return;
  }

  execFileSync(
    "cargo",
    ["run", "-p", "ephor-server", "--bin", "ephor-server", "--", "openapi", "--output", schemaJsonPath],
    {
      cwd: repoRoot,
      stdio: "inherit",
    },
  );
}

try {
  await exportOpenApiJson();

  const openapiTsCli = path.join(
    webDir,
    "node_modules",
    "openapi-typescript",
    "bin",
    "cli.js",
  );
  if (!fs.existsSync(openapiTsCli)) {
    throw new Error("openapi-typescript CLI not found; run `npm install` inside web/ first.");
  }

  execFileSync(process.execPath, [openapiTsCli, schemaJsonPath, "-o", outputPath], {
    cwd: webDir,
    stdio: "inherit",
  });

  console.log(`Generated TypeScript API schema at ${path.relative(repoRoot, outputPath)}`);
} finally {
  if (fs.existsSync(schemaJsonPath)) {
    fs.unlinkSync(schemaJsonPath);
  }
}
