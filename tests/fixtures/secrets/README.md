# Secret Scanning Test Fixtures

No static secret fixture files are committed to this directory.

## Why Fixtures Are Generated Dynamically

Committing realistic credential patterns (even synthetic ones) pollutes Git history and triggers
secret-scanning push protection. To keep the repository and its commit history completely free of
credential-like strings, all synthetic secret test cases are assembled dynamically at test runtime
from short inert fragments and written only inside ephemeral temporary directories / Git
repositories that are deleted when tests finish.

## Where Secret Tests Live

- **Adapter & redaction unit tests**: `crates/ephor-engines/src/secrets/gitleaks.rs`
  - Verifies redaction of short tokens, long tokens, PEM headers, and credentialed database URLs.
  - Verifies stable SHA-256 fingerprinting and cross-platform path relativization.
  - Verifies `dir` + `git` finding merging and sanitized error handling.
- **CLI & real-engine E2E tests**: `crates/ephor-cli/tests/secrets_e2e.rs`
  - Always-on offline tests verify fail-closed exit code `2`, `--allow-partial` exit code `0`,
    critical severity, rotation remediation, fingerprint deduplication, and zero plaintext leakage
    across terminal, canonical JSON, and SARIF 2.1.0 outputs.
  - Real-engine E2E tests (gated on `EPHOR_RUN_REAL_ENGINES=1`) initialize temporary Git
    repositories with both deleted commit-history secrets and untracked working-tree secrets, plus
    allowlisted lockfiles and placeholders, and run `ephor scan --only secrets --offline`.

## Running Locally

```bash
# Always-on offline unit and contract tests
cargo test --workspace

# Real Gitleaks E2E test (requires explicit opt-in setup once)
cargo build --bin ephor
./target/debug/ephor setup --tool gitleaks --skip-db
EPHOR_RUN_REAL_ENGINES=1 cargo test -p ephor-cli --test secrets_e2e
```
