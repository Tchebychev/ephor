# ADR 0005: Native Rust Secrets Detection Engine (Strangler Fig Migration from Gitleaks)

- **Status**: Accepted (Stages 1–3 Completed)
- **Date**: 2026-12-17

## Context

In V1 ([ADR 0001](./0001-rust-meta-orchestrator-strangler-fig.md)), `ephor` orchestrated Gitleaks (`8.30.1`) behind the `Scanner` trait to deliver a working secrets pillar quickly. Three developments now make replacing Gitleaks with a native Rust secrets engine the highest-leverage next step:

1. **Upstream velocity & supply-chain risk**: Gitleaks release cadence has slowed significantly, while `ephor` already maintains its own 100% Apache 2.0 curated catalog (`rules/secrets/gitleaks.toml`, 80 rules) and an automated non-regression matrix (`crates/ephor-cli/tests/secrets_detection_matrix/`, 150+ token variants, 50+ false-positive/near-miss cases, Git history & `--staged`, and zero-FP self-scan).
2. **No viable drop-in third-party replacement**: TruffleHog v3 is licensed under AGPL-3.0 (incompatible with `ephor`'s permissive Apache 2.0 promise) and centers on online network verification (conflicting with `ephor`'s offline-first design per [ADR 0002](./0002-offline-first-toolchain.md)).
3. **Architectural ceilings of subprocess orchestration**:
   - Users must run `ephor setup` (downloading and verifying an external binary) before scanning secrets.
   - Raw secrets pass through child-process JSON `stdout` before `ephor` redacts them.
   - Gitleaks' regex-only rule model prevents offline structural validation (e.g., GitHub CRC32 checksums, JWT JSON header/payload verification, ASN.1/PEM structure checks) and has produced duplicate raw + percent-decoded alerts requiring adapter-side workarounds.

## Decision

We will migrate the **Secrets** pillar from `GitleaksAdapter` to a **native Rust engine** (`NativeSecretsScanner`, `EngineKind::Native`) in `crates/ephor-engines/src/secrets/` following the Strangler Fig pattern:

1. **Compatible, extensible declarative rule format**:
   - Retain compatibility with `rules/secrets/gitleaks.toml` (RE2-compatible regexes, `secretGroup`, `keywords`, `entropy`, global & rule-level `allowlists`, and `stopwords`) so all 80 curated rules migrate with zero rewrites.
   - Extend the schema with optional fields (`validator`, `decoders`) to support offline structural validators and controlled decoding without breaking existing rule packs.
2. **Target synchronous Rust detection pipeline**:
   - **Pre-filtering**: target a single-pass multi-pattern keyword pre-filter via `aho-corasick` (ASCII case-insensitive) mapping directly to candidate rules.
   - **Pattern matching**: target linear-time RE2-equivalent evaluation via the `regex` crate (to avoid catastrophic backtracking) paired with Shannon entropy calculation matching current thresholds.
   - **In-memory redaction**: hash raw matches into canonical SHA-256 fingerprints ([ADR 0003](./0003-canonical-finding-and-fingerprinting.md)) and redact them in memory before constructing any `Finding`, avoiding subprocess `stdout` exposure.
   - **Directory & Git scanning**:
     - Working-tree walks via `ignore` (respecting `.gitignore`, unified `ephor.toml` excludes, allowlist paths, and binary file skipping) parallelized across files with `rayon`.
     - Phase 1 Git modes (`Full` history, `--diff <base>..HEAD`, `--staged`): line-streaming `git` diff/log parser targeting bounded line-level memory usage and deterministic commit attribution.
     - Phase 2 (follow-up): evaluate/adopt pure-Rust `gix` to remove the runtime `git` CLI dependency for history scanning.
3. **Planned zero-regression Strangler Fig cutover**:
   - **Stage 1 (Shadow / Opt-in)**: Implement `NativeSecretsScanner` behind `Scanner` alongside `GitleaksAdapter` (selectable via configuration / `--secrets-engine native`). Gate promotion on 100% parity across `secrets_detection_matrix` (all 80 rules, 150+ variants, 0 FP, 0 plaintext leaks), `secrets_e2e`, `diff_staged_e2e`, and `nightly-bench` (`secrets_curated` + OWASP Juice Shop).
   - **Stage 2 (Default Cutover)**: Switch `NativeSecretsScanner` to the default secrets engine (`engine = "ephor-secrets"`), remove Gitleaks from mandatory `ephor setup`, `ephor doctor`, and air-gapped Docker builds, while keeping external CLI-to-SARIF plugins available for custom scanners.
   - **Stage 3 (Differentiated Evolution — Completed)**: Added offline structural validators (`github_crc32`, `jwt_json`, `pem_structure`), controlled percent/base64 decoding with single-finding deduplication, expanded the Apache 2.0 curated catalog to **155 high-precision rules**, and isolated Git history/diff traversal behind the `GitHistoryBackend` trait.

## Pure-Rust `gix` Git Backend Evaluation

During Stage 3 (#30), we evaluated replacing the line-streaming `git` CLI backend (`CliGitHistoryBackend`) with `gix` (gitoxide):

| Dimension | `CliGitHistoryBackend` (Selected Default) | Pure-Rust `gix` |
|---|---|---|
| **Workspace MSRV** | Preserves **Rust 1.82** | Current `gix` releases require **Rust 1.88** (Edition 2024) |
| **Dependency & Build Footprint** | Zero additional crates (`0` extra compile cost for `linux-musl`, macOS, Windows, Docker) | Adds ~100 crates and substantially increases cross-compilation times |
| **Runtime `git` Dependency** | Uses `git` CLI (already required by `ephor-core::git` for SAST/SCA `--diff` & `--staged` and bundled in CI/Docker) | Would remove `git` only for Secrets while SAST/SCA diffing still requires `git` |
| **Edge-Case Compatibility** | Battle-tested handling of packfiles, submodules, renames, shallow clones, and unborn HEADs | Higher maintenance surface across Git repository edge cases |
| **Memory & Throughput** | Bounded `O(line)` streaming via `BufRead::read_until`; measured in CI at `81 ms` on `secrets_curated` (`0` FP) and `936 ms` on full pinned OWASP Juice Shop with all 155 rules (`0` FP across all 75 added rules) | Comparable for object reading, higher binary size |

**Decision**: Retain `CliGitHistoryBackend` as the default implementation behind the new `GitHistoryBackend` trait (`NativeSecretsScanner::with_git_backend`). Revisit adopting a `gix` implementation only if/when `ephor-core::git` also migrates off the `git` CLI and the workspace MSRV advances to 1.88+.

## Consequences

- **Zero-setup secrets scanning (post Stage 2)**: `ephor scan --only secrets` and `pre-commit` hooks will work out of the box from a single static binary with zero external downloads and smaller air-gapped Docker images.
- **Improved precision & evolvability (post Stage 3)**: Offline validators and controlled decoders are expected to reduce false positives on real repositories while remaining 100% Apache 2.0 and 100% offline-first.
- **Consistent cross-OS behavior**: Single Rust implementation on Linux, macOS, and Windows once cut over, with performance and memory targets verified in CI benchmarks.
- **New internal maintenance ownership**: `ephor` owns the secret-scanning engine and future rule expansion, mitigated by keeping the core engine small, synchronous, pure-Rust, and guarded by the 155-rule non-regression matrix.
- **Fingerprint continuity note**: Switching `Finding.engine` from `"gitleaks"` to `"ephor-secrets"` preserves SHA-256 fingerprints because `compute_fingerprint(pillar, rule_id, file_path, context_snippet)` hashes `(pillar, rule_id, normalized_file, whitespace_normalized_context_snippet)` — not `engine` — ensuring existing `.ephor-baseline.json` files remain valid across the cutover.
