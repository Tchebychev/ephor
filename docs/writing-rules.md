# Writing Rules (No Rust Required)

All curated rules in `rules/` are licensed under **Apache 2.0** and validated automatically in CI.

## SAST Rules (`rules/sast/<lang>/`)

1. Create `<rule-name>.yaml` using the OpenGrep/Semgrep rule schema with a namespaced ID (`sast.<lang>.<slug>`).
2. Add a sibling test file `<rule-name>.<ext>` containing both:
   - True positive lines annotated with `ruleid: <rule-id>`
   - False positive / safe lines annotated with `ok: <rule-id>`
3. Validate locally with OpenGrep:

```bash
opengrep --test rules/sast/
```

## Secret Rules (`rules/secrets/gitleaks.toml`)

Curated secret rules (155 Apache 2.0 rules) are compiled directly by `ephor`'s built-in native Rust secrets engine (`ephor-secrets`, using `aho-corasick` + linear-time RE2 `regex` + optional offline structural `validator` and controlled `decoders`) and remain compatible with the optional Gitleaks adapter:

1. Add a `[[rules]]` entry with a namespaced ID (`secrets.<provider>.<slug>`), a bounded RE2-compatible regex (no lookarounds/backreferences), `secretGroup = 1`, lowercase pre-filter `keywords`, and optional `entropy` / `validator` / `decoders`.
2. Add dynamically assembled synthetic test cases and near-miss/anti-FP cases in `crates/ephor-cli/tests/secrets_detection_matrix/` (never commit raw credential literals) and verify with `cargo test -p ephor-cli --test secrets_detection_matrix`.
