# ADR 0012: Dependency Graphs from Lockfiles, with Opt-In Registry Resolution

- **Status**: Accepted
- **Date**: 2026-12-23
- **Spec**: [`Tchebychev/ephor#75`](https://github.com/Tchebychev/ephor/issues/75)

## Context

A `ScanReport` only listed vulnerable packages. Users could not see the full dependency tree of a **Project**, explain why a transitive package is present, or locate private packages. `osv-scanner` reports packages and vulnerabilities, not the links between them.

## Decision

1. **A canonical `DependencyGraph` in `ephor-core`**, one per manifest, carried by the optional `ScanReport.dependency_graphs` (`schema_version` stays `1`). It records completeness (`complete`, `partial`, `flat`), package origin (public, private registry, Git, path, workspace) and only the **host** of registries: lockfile URLs may embed credentials.
2. **Lockfiles first, offline** (`ephor-lockfiles`): `Cargo.lock`, `package-lock.json` / `npm-shrinkwrap.json`, `yarn.lock`, `pnpm-lock.yaml`, `poetry.lock`, `uv.lock`, `composer.lock`, `packages.lock.json`, `pom.xml`, `gradle.lockfile`, `go.mod`. Private dependencies and their sub-dependencies are already in the lockfiles; no credential is needed. `pom.xml`, `gradle.lockfile` and `go.mod` do not record links and yield flat graphs.
3. **Registry resolution** (`ephor-resolver`, `--online` in the CLI, mandatory for server-side SCA ScanJobs) adds the missing Maven, Gradle and Go links from POMs, `.module` files and the `GOPROXY` protocol. Server ScanJobs use Maven Central and the public Go proxy by default, followed by any configured organization registries. Maven resolution (effective POM, `dependencyManagement`, BOM imports, mediation, scopes, exclusions, ranges, relocations, profiles) is checked against golden outputs of `mvn dependency:tree` and `mvn help:effective-pom`. Unlike `mvn`, a `<file>` profile activation only tests files of the analyzed project: any other path would probe the machine running the analysis.
4. **No build tool and no repository code is ever executed**: not `mvn`, `gradle`, `go`, `npm` or install scripts. Gradle is only supported through `gradle.lockfile`.
5. **Registry access on the server** only reaches the registries an `Admin` configured (repositories declared by scanned POMs are ignored), with credentials encrypted by the `KeyRing`, never returned by the API, and every request subject to the SSRF policy. In the CLI, `~/.m2/settings.xml`, `GOPROXY` and netrc apply as with `mvn` and `go`; server credentials reach repositories declared by project POMs only over HTTPS, with a warning; Gradle builds declaring `google()` also query Google's Maven repository.
6. **Vulnerabilities** are matched by the SCA engine on the same `(manifest, ecosystem, package, version)`. Packages found only by resolution are listed in a CycloneDX document given to `osv-scanner`; those it cannot check (no version, unread lockfile, no database) are flagged `unanalyzed`. Finding fingerprints are unchanged.
7. **ephor Server** keeps the latest graphs per **TrackedReference**, replaced only by `full` **ScanRun**s whose SCA engine succeeded (never by PR/MR, `diff` or `staged` scans). An **Alert** seen only through resolution (`registry_resolution` finding metadata) is closed only when a later full scan's graph of its manifest proves the package gone or changed, so a failed or skipped resolution never marks it `Fixed`.

## Considered Options

- **Running build tools** (`mvn dependency:tree`, `gradle dependencies`, `go mod graph`): exact, but executes repository plugins and build scripts, a remote code execution risk, notably on **Scanner**s.
- **Registry resolution for every ecosystem**: needs network and credentials, and can differ from what the project actually installs; lockfiles are authoritative.
- **`rv-resolver`**: resolves Maven but downloads artifacts and brings its own HTTP stack, bypassing the SSRF policy. `rv-maven-model`/`rv-maven-types` are used (pinned) for POM and version semantics only.

## Consequences

- Two new crates: `ephor-lockfiles` (pure parsing) and `ephor-resolver` (network, behind a `Fetcher` trait so each caller keeps its own transport policy).
- Maven parity relies on a young upstream model crate, pinned and covered by golden tests; `EPHOR_RUN_MAVEN_PARITY=1` replays `mvn` on the fixtures, in CI too.
- Encrypted `settings.xml` passwords are not supported. `gradle.lockfile` does not name direct dependencies: a module another one requires is shown only below it. An indirect Go module no `go.mod` requires has an unknown parent.
- Offline vulnerability databases now include Packagist and NuGet.
