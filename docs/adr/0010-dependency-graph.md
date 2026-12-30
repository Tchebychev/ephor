# ADR 0010: Dependency Graphs from Lockfiles with Opt-In Registry Resolution

- **Status**: Accepted
- **Date**: 2026-12-23
- **Updated**: 2026-12-30

## Context

A `ScanReport` previously listed only vulnerable packages. Users could not inspect a **Project**'s full dependency tree, trace why a transitive package is present, or identify private packages. `osv-scanner` reports packages and vulnerabilities, not parent-to-child links.

## Decision

1. **Canonical `DependencyGraph` in `ephor-core`**: Emit one graph per manifest in the optional `ScanReport.dependency_graphs` field (`schema_version` stays `1`). Record completeness (`complete`, `partial`, `flat`), package origin (`public`, `private_registry`, `git`, `path`, `workspace`, `unknown`), and only the bare registry **host** (never full lockfile URLs that may embed credentials).
2. **Offline lockfile parsers first (`ephor-lockfiles`)**: Parse `Cargo.lock`, `package-lock.json` / `npm-shrinkwrap.json`, `yarn.lock`, `pnpm-lock.yaml`, `poetry.lock`, `uv.lock`, `composer.lock`, `packages.lock.json`, `pom.xml`, `gradle.lockfile`, and `go.mod` completely offline, with sandboxed file reads and per-file panic isolation. Private packages and sub-dependencies already in lockfiles require no credentials. `pom.xml`, `gradle.lockfile`, and `go.mod` do not encode links and produce `flat` graphs offline.
3. **Registry link resolution (`ephor-resolver`)**: Add missing Maven, Gradle, and Go links from POMs, Gradle `.module` metadata, and `GOPROXY` — opt-in via `--online` in **ephor CLI** ([ADR 0002](./0002-offline-first-toolchain.md)) and mandatory during server-side SCA **ScanJob**s ([ADR 0008](./0008-opt-in-server-side-scanning.md)). Maven resolution (effective POM, `dependencyManagement`, BOM imports, mediation, scopes, exclusions, version ranges, relocations, profiles) is verified against `mvn dependency:tree` and `mvn help:effective-pom` golden fixtures. `<file>` profile activation checks only paths inside the analyzed project so repositories cannot probe the host filesystem.
4. **Never execute build tools or repository code**: Never invoke `mvn`, `gradle`, `go`, `npm`, or install scripts. Gradle is supported exclusively via `gradle.lockfile`.
5. **Strict registry trust boundaries**:
   - On **ephor Server**, **Scanner** workers query Maven Central and `proxy.golang.org` by default plus Organization registries configured by an `Admin` (ignoring repositories declared by scanned POMs). Credentials are encrypted with `KeyRing`, never returned by the API, and every request follows the SSRF policy.
   - In **ephor CLI**, `--online` honors `~/.m2/settings.xml`, `GOPROXY`, and `.netrc` as `mvn` and `go` do; credentials reach POM-declared repositories only over HTTPS (with a warning), and Gradle builds declaring `google()` also query Google's Maven repository.
6. **Vulnerability matching without fingerprint churn**: Match vulnerabilities in `osv-scanner` by `(manifest, ecosystem, package, version)`. Supply resolution-only packages via a CycloneDX document; flag packages `osv-scanner` cannot check (missing version, unread manifest, missing offline DB) as `unanalyzed`. **Finding** fingerprints remain unchanged ([ADR 0003](./0003-canonical-finding-and-fingerprinting.md)).
7. **Per-reference snapshot storage and safe alert closure**: **ephor Server** sanitizes and stores the latest graphs per **TrackedReference**, replaced only by `full` **ScanRun**s whose SCA engine succeeded (never by `diff` or `staged` scans). An **Alert** discovered only through resolution (`registry_resolution` finding metadata) transitions to `Fixed` only when a later full scan's graph for its manifest proves the package absent or changed, so a failed or skipped resolution never closes it prematurely.

## Alternatives Considered

- **Running build tools (`mvn dependency:tree`, `gradle dependencies`, `go mod graph`)**: Exact, but executes repository plugins and build scripts — a remote code execution risk, especially on **Scanner** workers.
- **Registry resolution for every ecosystem**: Requires network and credentials and can diverge from locked installations; lockfiles remain authoritative where links exist.
- **`rv-resolver` end-to-end**: Downloads artifacts and brings its own HTTP stack, bypassing the server SSRF policy. Only `rv-maven-model` and `rv-maven-types` are used (pinned) for POM and version semantics.

## Consequences

- Adds two focused workspace crates: `ephor-lockfiles` (pure offline parsing) and `ephor-resolver` (network resolution behind a `Fetcher` trait so CLI and Server enforce their own transport/SSRF policies).
- Maven parity relies on pinned `rv-maven-model` / `rv-maven-types` guarded by golden tests (`EPHOR_RUN_MAVEN_PARITY=1` replays `mvn` in CI).
- Known ecosystem limits: encrypted `settings.xml` passwords are not supported; `gradle.lockfile` does not mark direct roots explicitly; an indirect Go module not referenced by any resolved `go.mod` has an unknown parent.
- Offline OSV databases expand to all 7 supported ecosystems (adding Packagist and NuGet; see [ADR 0002](./0002-offline-first-toolchain.md)).
