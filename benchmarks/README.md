# Precision, Recall & Performance Benchmarks

Nightly CI (`.github/workflows/nightly-bench.yml`) evaluates `ephor` strictly offline (`ephor scan --offline`) against curated fixtures and a pinned public security corpus to prevent regressions in coverage (true positives), noise (false positives), and execution latency.

## Suites & Thresholds

Configured in [thresholds.json](./thresholds.json):

- **`sast_curated`**: Multi-language vulnerable & clean fixtures (JS/TS, Python, Go, Java).
- **`sca_curated`**: Known-vulnerable lockfiles across all 5 V1 ecosystems (npm, PyPI, Go, Maven, Cargo) + clean case.
- **`secrets_curated`**: Dynamically synthesized working-tree & deleted Git-history leaks + safe/allowlisted repo (also verifies zero plaintext secret leakage).
- **`public_owasp_juice_shop`**: Pinned public commit of `juice-shop/juice-shop` (`e8f71c9cd6d9d800c7eebe8880484cdd06fc75d4`), cloned beforehand and scanned strictly offline.

## Running Locally

```bash
# 1. Run harness unit tests
python3 -m unittest benchmarks/test_harness.py

# 2. Ensure release binary and offline engines/DBs are installed
cargo build --release --bin ephor
./target/release/ephor setup

# 3. Run offline benchmarks against configured thresholds
python3 benchmarks/run_benchmarks.py \
  --ephor ./target/release/ephor \
  --thresholds benchmarks/thresholds.json \
  --output benchmark-results.json
```

If any suite drops below `min_tp`, exceeds `max_fp`, or exceeds `max_duration_ms`, the runner prints an actionable regression diff (`expected` vs `actual`) and exits with code `1`.
