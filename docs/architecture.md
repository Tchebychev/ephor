# ephor Architecture

## Workspace Layout

`ephor` is structured as a 7-crate Rust workspace (plus `ephor-server`, see [ADR 0006](./adr/0006-ephor-server-architecture.md)) with strict unidirectional dependencies:

- `ephor-core`: canonical finding and dependency graph models, `ephor.toml` config, `Scanner` & `Reporter` traits, Git diff scoping, SHA-256 fingerprinting, inline suppressions, baselines, fail-closed policy, and parallel `rayon` runner. Zero CLI, HTTP, or third-party engine dependencies.
- `ephor-engines`: concrete `Scanner` implementations (`ephor-secrets` native Rust secrets engine, `opengrep`, `osv`, optional `gitleaks`, and generic `sarif_cli` plugins). Future native Rust engines live alongside adapters under `sast/`, `sca/`, and `secrets/`.
- `ephor-lockfiles`: offline lockfile and manifest parsers producing dependency graphs ([ADR 0012](./adr/0012-dependency-graph.md)).
- `ephor-resolver`: opt-in Maven, Gradle and Go link resolution from registries, without running build tools.
- `ephor-reporters`: `terminal`, canonical `json`, and `sarif` 2.1.0 reporters.
- `ephor-toolchain`: offline binary/DB resolver (`PATH` + cache), opt-in SHA-256 verified installer (`ureq`), and `doctor` diagnostics.
- `ephor-cli`: thin `clap` binary wiring commands (`scan`, `deps`, `setup`, `update`, `baseline`, `doctor`) and strict CI exit codes (`0 / 1 / 2`).

The Terraform provider is a separate Go module in [`terraform-provider/`](../terraform-provider/), outside the Cargo workspace. Its provider core uses Go 1.25+ and Terraform Plugin Framework v1.19.0 to authenticate to the Ephor server API; it does not provision resources at GitLab, GitHub, or an identity provider.

## Execution Pipeline (`ephor scan`)

1. Load `ephor.toml` and resolve Git scope (`full`, `--diff <ref>`, or `--staged`).
2. Resolve binaries, curated rules, and offline OSV DB via `ephor-toolchain` without network calls.
3. Execute active `Scanner` implementations in parallel via `rayon`.
4. Normalize outputs into canonical `Finding` items and deduplicate by stable SHA-256 fingerprint.
5. Apply inline suppressions (`ephor:ignore[...]` with expiration validation) and versioned baselines.
6. Sort deterministically, render via the selected `Reporter`, and enforce fail-closed exit code policy.

## Strangler Fig Migration Path

Because `ephor-core`, `ephor.toml`, fingerprints, baselines, and reporters never depend on third-party tool schemas, each pillar can migrate to a native Rust engine independently:

1. **Secrets** — **Done** (default built-in native Rust `aho-corasick` + `regex` + entropy + streaming Git engine; see [ADR 0005](./adr/0005-native-rust-secrets-engine.md))
2. **SCA** (`osv-scanner` -> native Rust lockfile parsers + embedded offline OSV index)
3. **SAST** (`opengrep` -> native Rust Tree-sitter AST + dataflow engine)
