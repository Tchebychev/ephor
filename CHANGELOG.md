# Changelog

All notable changes to `ephor` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0](https://github.com/Tchebychev/ephor/compare/274507d14c3b7e69c9cf094684afa700ede95ff0...0.1.0) - 2026-12-30

This first release consolidates the project's history from its initial commit.

### Added

- *(cli)* establish the Rust workspace and offline-first CLI for SAST, SCA, and secret scanning, with pinned toolchains, Git diff/staged scans, baselines, suppressions, multi-engine adapters, and terminal, JSON, and SARIF reports ([#13](https://github.com/Tchebychev/ephor/pull/13), [#15](https://github.com/Tchebychev/ephor/pull/15), [#16](https://github.com/Tchebychev/ephor/pull/16), [#17](https://github.com/Tchebychev/ephor/pull/17), [#18](https://github.com/Tchebychev/ephor/pull/18), [#19](https://github.com/Tchebychev/ephor/pull/19), [#20](https://github.com/Tchebychev/ephor/pull/20))
- *(secrets)* ship curated rule catalogs and detection matrices, then add the native Rust rule compiler and scanner for files and Git history, growing to 155 rules with offline validators and decoders ([#23](https://github.com/Tchebychev/ephor/pull/23), [#24](https://github.com/Tchebychev/ephor/pull/24), [#25](https://github.com/Tchebychev/ephor/pull/25), [#32](https://github.com/Tchebychev/ephor/pull/32), [#34](https://github.com/Tchebychev/ephor/pull/34), [#36](https://github.com/Tchebychev/ephor/pull/36), [#37](https://github.com/Tchebychev/ephor/pull/37), [#39](https://github.com/Tchebychev/ephor/pull/39))
- *(server)* provide the Ephor Server AppSec platform with organization and project management, authentication, RBAC, audit, integrations, Security Gates, scans, schedules, and live logs ([#65](https://github.com/Tchebychev/ephor/pull/65), [#111](https://github.com/Tchebychev/ephor/pull/111), [#117](https://github.com/Tchebychev/ephor/pull/117), [#119](https://github.com/Tchebychev/ephor/pull/119), [#120](https://github.com/Tchebychev/ephor/pull/120))
- *(deps)* add recursive dependency graphs, focused vulnerability views, and correct fixed-version selection ([#106](https://github.com/Tchebychev/ephor/pull/106), [#113](https://github.com/Tchebychev/ephor/pull/113), [#114](https://github.com/Tchebychev/ephor/pull/114))
- *(scm)* add Git reference inventory and scan controls, shareable project sections, and public GitHub/GitLab repository import ([#107](https://github.com/Tchebychev/ephor/pull/107), [#108](https://github.com/Tchebychev/ephor/pull/108), [#110](https://github.com/Tchebychev/ephor/pull/110), [#116](https://github.com/Tchebychev/ephor/pull/116))
- *(distribution)* ship multi-platform signed binaries, Docker and air-gapped images, Helm packaging, and build provenance ([#21](https://github.com/Tchebychev/ephor/pull/21), [#22](https://github.com/Tchebychev/ephor/pull/22), [#38](https://github.com/Tchebychev/ephor/pull/38))

### Changed

- *(scm)* [**breaking**] simplify public SCM configuration and make public repository imports available by default ([#122](https://github.com/Tchebychev/ephor/pull/122))
- *(server)* [**breaking**] restrict ScanJob monitoring and report scanner capacity ([#123](https://github.com/Tchebychev/ephor/pull/123))
- *(server)* [**breaking**] remove PR/MR Delta scan support ([#124](https://github.com/Tchebychev/ephor/pull/124))
- *(server)* [**breaking**] consolidate 38 SQL migrations into 7; existing databases with historical migration records require a fresh database or schema reset ([#127](https://github.com/Tchebychev/ephor/pull/127))

### Fixed

- *(web)* improve project navigation and ScanJob controls, and preserve historical secret SCM links ([#74](https://github.com/Tchebychev/ephor/pull/74), [#112](https://github.com/Tchebychev/ephor/pull/112), [#118](https://github.com/Tchebychev/ephor/pull/118), [#121](https://github.com/Tchebychev/ephor/pull/121))

### Security

- harden Git scanning, cancellation, redaction, proxy handling, authentication, CSRF checks, and SCM webhook validation ([#128](https://github.com/Tchebychev/ephor/pull/128))

### Other

- *(quality)* establish release and CI conventions, consolidate architecture decision records, and improve test coverage and reliability ([#11](https://github.com/Tchebychev/ephor/pull/11), [#12](https://github.com/Tchebychev/ephor/pull/12), [#31](https://github.com/Tchebychev/ephor/pull/31), [#33](https://github.com/Tchebychev/ephor/pull/33), [#40](https://github.com/Tchebychev/ephor/pull/40), [#41](https://github.com/Tchebychev/ephor/pull/41), [#126](https://github.com/Tchebychev/ephor/pull/126), [#129](https://github.com/Tchebychev/ephor/pull/129))
