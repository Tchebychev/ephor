# Writing Adapters & Plugins

## Option 1 — External SARIF Plugin (Zero Code)

Any CLI tool that outputs SARIF 2.1.0 to stdout can be attached via `ephor.toml`:

```toml
[[plugins]]
name = "checkov"
pillar = "sast"
command = ["checkov", "-d", "{target}", "-o", "sarif"]
```

Results automatically inherit ephor's deduplication, stable fingerprints, inline suppressions, baselines, and fail-closed policy.

## Option 2 — Rust `Scanner` Adapter (or Native Engine)

1. Implement `ephor_core::scanner::Scanner` in `crates/ephor-engines/src/<pillar>/`.
2. Normalize all paths (`normalize_path`), compute stable fingerprints (`compute_fingerprint`), and redact any secret values before constructing `Finding`.
3. Register the provider in `crates/ephor-engines/src/registry.rs`.
4. Add unit tests covering JSON/SARIF parsing, edge cases, and diff-mode behavior.
