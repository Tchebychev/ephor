## Summary

- What changed and why?

## Checklist

- [ ] PR title follows Conventional Commits (`feat`, `fix`, `docs`, `chore`, `refactor`, `test`, `ci`, `build`, `perf`)
- [ ] Short-lived branch targeting `main` (Trunk Based Development)
- [ ] `cargo fmt --all -- --check` passes
- [ ] `cargo clippy --workspace --all-targets -- -D warnings` passes
- [ ] `cargo test --workspace` passes
- [ ] Rule changes include both TP (`ruleid:`) and FP (`ok:`) fixtures
- [ ] Docs / ADRs updated if public contracts changed
