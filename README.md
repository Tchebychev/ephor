# ephor

**ephor** is an open-source (Apache 2.0), offline-first AppSec CLI written in Rust that unifies **SAST**, **SCA**, and **Secret Scanning** behind a single configuration, normalized finding model, stable fingerprinting, baseline management, and SARIF 2.1.0 reporting.

## Why ephor?

- **100% open source and free**: Apache 2.0 for the engine and all curated rules — no open-core tier or paid rulesets.
- **Offline-first by default**: `ephor scan` makes zero network calls. Toolchain downloads and offline vulnerability DB updates are explicit opt-in commands (`ephor setup`, `ephor update`) verified by SHA-256.
- **Unified governance**: one config (`ephor.toml`), stable fingerprints across line shifts, versioned baselines, inline suppressions with reason and expiration (`ephor:ignore[...]`), fail-closed exit codes (`0 / 1 / 2`), and unified SARIF 2.1.0 output.
- **Built to evolve (Strangler Fig)**: `ephor` pairs a **built-in native Rust secrets engine** (`ephor-secrets`, zero external binary setup) with best-of-breed OSS engines (**OpenGrep** for SAST, **OSV-Scanner** for SCA) plus any external CLI emitting SARIF. Strict internal `Scanner` contracts allow progressively replacing the remaining external engines (`SCA -> SAST`) without breaking CLI, config, or SARIF consumers.

## V1 Scope

- **SAST** (curated low-noise rules): JavaScript/TypeScript, Python, Go, Java
- **SCA** (CVE/OSV offline matching): npm/pnpm/yarn, PyPI, Go modules, Maven/Gradle, Cargo
- **Secrets**: filesystem + Git commit history / `--diff` / `--staged`

## Quick Start

```bash
# Build from source (requires Rust 1.94+)
cargo build --release

# Verify local engines and offline databases
ephor doctor

# Opt-in: download pinned engines & offline vulnerability DB (SHA-256 verified)
ephor setup

# Run a full offline scan
ephor scan .

# Run a PR diff scan with SARIF output
ephor scan . --diff origin/main --format sarif --output ephor.sarif.json

# Create or refresh a baseline for legacy repositories
ephor baseline update .
```

## Dependency Tree

`ephor deps` reads the lockfiles of a project (offline) and prints its dependency tree, private packages and vulnerabilities included:

```bash
ephor deps .                          # full tree
ephor deps . --depth 1                # direct dependencies only
ephor deps . --why urllib3@2.2.3      # every path leading to a package
ephor deps . --vulnerable             # only the branches with a vulnerability
ephor deps . --format json
ephor deps . --online                 # also read Maven, Gradle and Go links from registries
```

Supported: npm, Yarn, pnpm, Cargo, Poetry, uv, Composer, NuGet, Maven, Gradle (`gradle.lockfile`) and Go. Maven, Gradle and Go files do not record links: without `--online` they are listed flat. `--online` uses `~/.m2/settings.xml`, `GOPROXY` and netrc like `mvn` and `go`, and never runs a build tool; like Maven, it sends the `settings.xml` credentials of a server to the repository of the same id declared by the project (HTTPS only), so use it on projects you trust. Encrypted `settings.xml` passwords are not supported. `--maven-profile` activates profiles as `mvn -P`. `ephor scan` includes the graphs in the JSON report, which **ephor Server** shows in the **Dépendances** view of a project.

## Exit Codes

| Code | Meaning |
|---|---|
| `0` | Scan completed; no active findings at or above `--fail-on` (default: `high`) |
| `1` | Scan completed; active findings detected at or above `--fail-on` |
| `2` | Execution/configuration error or engine failure (fail-closed unless `--allow-partial`) |

## Architecture, Integrations & Contributing

- [CI/CD & Distribution Integrations (Docker, GitHub Actions, GitLab CI, pre-commit)](./docs/integrations.md)
- [Architecture overview](./docs/architecture.md)
- [Architecture Decision Records (ADRs)](./docs/adr/README.md)
- [Contributing guide](./CONTRIBUTING.md)
- [Writing SAST & Secret rules (no Rust required)](./docs/writing-rules.md)
- [Writing Rust adapters & SARIF plugins](./docs/writing-adapters.md)
- [Security policy](./SECURITY.md)

## License

Apache License 2.0 — see [LICENSE](./LICENSE).
