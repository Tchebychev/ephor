# Integration Fixtures

This directory holds minimal synthetic repositories covering ephor's V1 vertical slice:

- `sast/`: JS/TS, Python, Go, Java vulnerable and clean snippets.
- `sca/`: Minimal dependency lockfiles across npm, PyPI, Go, Maven/Gradle, and Cargo.
- `secrets/`: Synthetic documentation-safe secret patterns (never real credentials) and git history tests.
- `suppressions/`: Inline `ephor:ignore[...]` active/expired directives and baseline fixtures.
