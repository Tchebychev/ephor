# ADR 0005: Native Rust Secrets Detection Engine

- **Status**: Accepted
- **Date**: 2026-12-17
- **Updated**: 2026-12-30

## Context

In V1 ([ADR 0001](./0001-rust-meta-orchestrator-strangler-fig.md)), `ephor` orchestrated Gitleaks behind the `Scanner` trait. Subprocess orchestration had clear ceilings: users had to download an external binary via `ephor setup` before scanning secrets, raw secrets passed through child-process JSON `stdout` prior to redaction, and regex-only rules could not perform offline structural checks (such as GitHub CRC32 checksums, JWT JSON validation, or PEM structure verification) without false positives or duplicate percent-decoded alerts. TruffleHog v3 is not a viable drop-in alternative due to its AGPL-3.0 license and online-verification focus ([ADR 0002](./0002-offline-first-toolchain.md)).

## Decision

Replace Gitleaks as the default **Secrets** pillar with a built-in **native Rust engine** (`NativeSecretsScanner`, engine name `ephor-secrets`, `EngineKind::Native`) in `crates/ephor-engines/src/secrets/native/`:

1. **Default native cutover**: `NativeSecretsScanner` is the default secrets engine. Gitleaks is excluded from mandatory `ephor setup`, `ephor doctor`, and OCI images, while `GitleaksAdapter` remains available via opt-in `--secrets-engine gitleaks` alongside generic SARIF plugins.
2. **Compatible, extensible Apache 2.0 rule catalog**: Embed `rules/secrets/gitleaks.toml` (155 curated Apache 2.0 rules) directly in the binary. Preserve compatibility with RE2-compatible regexes, `secretGroup`, `keywords`, `entropy`, allowlists, and `stopwords`, and extend the schema with optional offline `validator` (`github_crc32`, `jwt_json`, `pem_structure`) and controlled `decoders` (`percent`, `base64`) with single-finding deduplication.
3. **Synchronous detection and in-memory redaction**: Run a single-pass ASCII case-insensitive `aho-corasick` keyword pre-filter, linear-time `regex` matching, Shannon entropy filtering, and parallel working-tree walks via `ignore` + `rayon`. Compute canonical SHA-256 fingerprints ([ADR 0003](./0003-canonical-finding-and-fingerprinting.md)) and redact matched secrets in memory before constructing any `Finding`.
4. **Streaming Git backend behind a trait**: Isolate Git traversal (`full` history, `--diff`, `--staged`) behind `GitHistoryBackend` with `CliGitHistoryBackend` as the default line-streaming parser (`O(line)` memory, deterministic commit attribution).

## Alternatives Considered

- **TruffleHog v3**: AGPL-3.0 conflicts with Apache 2.0, and online credential verification conflicts with offline-first scanning ([ADR 0002](./0002-offline-first-toolchain.md)).
- **Pure-Rust `gix` (gitoxide) Git backend**: Evaluated against `CliGitHistoryBackend`. Rejected as the default because it adds ~100 crates and cross-compilation overhead, expands maintenance across Git edge cases (packfiles, submodules, shallow clones, unborn HEADs), and still leaves a runtime `git` dependency because `ephor-core::git` uses the `git` CLI for SAST/SCA `--diff` and `--staged`. Revisit only if `ephor-core::git` also migrates off the `git` CLI.

## Consequences

- **Zero-setup secrets scanning**: `ephor scan --only secrets` and `pre-commit` hooks work out of the box from a single static binary with smaller air-gapped OCI images and no subprocess secret exposure.
- **Higher precision offline**: Structural validators and controlled decoders reduce false positives while staying 100% Apache 2.0 and offline-first.
- **Fingerprint continuity**: Changing `Finding.engine` from `"gitleaks"` to `"ephor-secrets"` preserves existing `.ephor-baseline.json` files and server **Alert** identities because `compute_fingerprint` does not hash `engine`.
- **Internal maintenance ownership**: `ephor` owns the detector and 155-rule catalog, mitigated by keeping the implementation synchronous, compact, and guarded by the `secrets_detection_matrix` non-regression suite.
