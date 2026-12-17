## Context & Motivation

<!-- 1–3 sentences explaining why this change exists. Link the tracked issue: Closes #<n> or Refs #<n>. -->

## Changes

<!-- Concise bullet list of behavioral changes (avoid file-by-file diff recaps). -->
-

## Verification

<!-- Exact commands executed and observed outcomes. -->
- [ ] `cargo fmt --all -- --check`
- [ ] `cargo clippy --workspace --all-targets -- -D warnings`
- [ ] `cargo test --workspace`

## Risk & Compatibility

- **Breaking changes**: None
- **Offline-first / security impact**: None

## Checklist

- [ ] PR title follows Conventional Commits (`feat`, `fix`, `docs`, `chore`, `refactor`, `test`, `ci`, `build`, `perf`)
- [ ] Short-lived branch targeting `main` (Trunk Based Development)
- [ ] Self-reviewed with `/mattpocock-skills:code-review` before merge
- [ ] Rule changes include both TP (`ruleid:`) and FP (`ok:`) fixtures (if applicable)
- [ ] Docs / ADRs updated for public contract changes (if applicable)
