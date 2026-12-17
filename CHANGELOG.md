# Changelog

All notable changes to `ephor` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- Initial Rust workspace (`ephor-core`, `ephor-engines`, `ephor-reporters`, `ephor-toolchain`, `ephor-cli`).
- Canonical finding model, stable SHA-256 fingerprinting, versioned baselines, and inline suppressions (`ephor:ignore[...]`).
- V1 engine adapters for OpenGrep (SAST), OSV-Scanner (SCA), Gitleaks (Secrets), and generic CLI-to-SARIF plugins.
- Offline-first toolchain resolver, SHA-256 verified installer, and `doctor` diagnostics.
- Terminal, canonical JSON, and SARIF 2.1.0 reporters.
- Curated starter rules and test fixtures across JS/TS, Python, Go, Java, SCA lockfiles, and secrets.
- CI workflows, Dockerfile all-in-one, GitHub Action, GitLab CI template, and pre-commit hook.
