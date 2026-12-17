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

1. Add a `[[rules]]` entry with a namespaced ID (`secrets.<provider>.<slug>`), a bounded regex, and fast pre-filter `keywords`.
2. Verify low false-positive rates on representative repositories and never commit real credentials in fixtures.
