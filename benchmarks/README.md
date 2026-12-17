# Precision, Recall & Performance Benchmarks

Nightly CI evaluates `ephor` against public security corpora to prevent regressions in noise (false positives), coverage (true positives), and execution speed:

- **SAST accuracy**: OWASP Benchmark (Java), OWASP Juice Shop (JS/TS), and curated Python/Go vulnerability suites.
- **SCA coverage**: Known-vulnerable lockfile snapshots across npm, PyPI, Go, Maven/Gradle, and Cargo.
- **Secrets precision**: Synthetic + public test corpora measuring false-positive rate and scan throughput.

All benchmark runs execute strictly offline (`ephor scan --offline`).
