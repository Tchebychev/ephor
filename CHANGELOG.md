# Changelog

All notable changes to `ephor` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- *(admin UI)* separate public repository imports from private GitHub and GitLab integrations
- *(public SCM)* optionally queue an initial server-side scan when importing a public repository
- *(public SCM)* show active provider quotas and add cause-specific retry guidance without requiring a PAT
- *(public SCM)* adapt API pacing to provider quota headers and reserve remaining requests for interactive probes
- *(security gates)* support nested `AND`/`OR` condition groups in one policy

### Changed

- *(public SCM)* allow an unlimited ScanJob queue by default while keeping actual execution bounded by scanner workers
- *(public SCM)* show the minimum GitHub and GitLab token permissions beside the optional token fields
- *(SCA)* support repository-scoped SCA-only manifest exclusions, preserving other scan pillars

### Fixed

- *(scanner UI)* apply the WARN and ERROR colors to the compact ScanJob log stream
- *(public SCM)* check API availability before fetching Git references and return distinct rate-limit causes with retry delays
- *(public SCM)* handle GitHub protocol-v2 reference advertisements during anonymous repository checks
- *(public SCM)* reuse fresh verification results during import to avoid a redundant anonymous request
- *(public SCM)* preserve public ScanJob eligibility when an Organization has no explicit settings row
- *(scanner)* revalidate public repository IDs with conditional ETags and include sanitized failure reasons in ScanJob logs

## [0.3.0](https://github.com/Tchebychev/ephor/compare/0.2.0...0.3.0) - 2026-12-17

### Added

- *(secrets)* expand catalog to 155 rules and add GitHistoryBackend ([#39](https://github.com/Tchebychev/ephor/pull/39))
- *(secrets)* add offline structural validators and controlled decoders ([#37](https://github.com/Tchebychev/ephor/pull/37))
- *(secrets)* switch native Rust secrets engine to default ([#36](https://github.com/Tchebychev/ephor/pull/36))
- *(secrets)* implement native Scanner for working tree and Git ([#34](https://github.com/Tchebychev/ephor/pull/34))

## [0.2.0](https://github.com/Tchebychev/ephor/compare/0.1.0...0.2.0) - 2026-12-17

### Added

- *(secrets)* add native Rust rule compiler and detector ([#32](https://github.com/Tchebychev/ephor/pull/32))
- *(secrets)* expand secret catalog to 80 rules and 150+ variant matrix ([#23](https://github.com/Tchebychev/ephor/pull/23))
- *(plugins)* harden external CLI-to-SARIF plugin bridge ([#20](https://github.com/Tchebychev/ephor/pull/20))
- *(diff)* implement pillar-aware --diff and --staged scanning ([#19](https://github.com/Tchebychev/ephor/pull/19))
- *(core)* enforce global excludes, waiver warnings, and baseline ([#18](https://github.com/Tchebychev/ephor/pull/18))
- *(secrets)* scan files and Git history with strict redaction ([#17](https://github.com/Tchebychev/ephor/pull/17))
- *(sca)* harden offline OSV-Scanner and add 5-ecosystem E2E ([#16](https://github.com/Tchebychev/ephor/pull/16))
- *(sast)* add curated 4-language rules and offline SAST E2E ([#15](https://github.com/Tchebychev/ephor/pull/15))
- *(toolchain)* pin V1 artifacts and SHA-256 archive setup ([#13](https://github.com/Tchebychev/ephor/pull/13))

### Other

- *(sca)* add multi-lockfile known-CVE detection matrix ([#25](https://github.com/Tchebychev/ephor/pull/25))
- *(sast)* add 20-rule SAST detection matrix and zero-FP corpus ([#24](https://github.com/Tchebychev/ephor/pull/24))

### Added
- Initial Rust workspace (`ephor-core`, `ephor-engines`, `ephor-reporters`, `ephor-toolchain`, `ephor-cli`).
- Canonical finding model, stable SHA-256 fingerprinting, versioned baselines, and inline suppressions (`ephor:ignore[...]`).
- V1 engine adapters for OpenGrep (SAST), OSV-Scanner (SCA), Gitleaks (Secrets), and generic CLI-to-SARIF plugins.
- Offline-first toolchain resolver, SHA-256 verified installer, and `doctor` diagnostics.
- Terminal, canonical JSON, and SARIF 2.1.0 reporters.
- Curated starter rules and test fixtures across JS/TS, Python, Go, Java, SCA lockfiles, and secrets.
- CI workflows, Dockerfile all-in-one, GitHub Action, GitLab CI template, and pre-commit hook.
