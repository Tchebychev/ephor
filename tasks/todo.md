# Task List: Ephor Terraform Provider — `provider-core-auth`

Source spec: [SPEC-provider-core-auth.md](../spec/SPEC-provider-core-auth.md)
Implementation plan: [plan.md](./plan.md)

Status: Implementation complete — local checks passed; GitHub Actions is configured for the next PR.

## Task 1: Scaffolding the isolated Go provider module

**Status:** Complete

**Description:** Create the standalone Go module, provider server entry point, and minimal provider identity/schema. Pin Terraform Plugin Framework v1.19.0 and set the server address to `registry.terraform.io/tchebychev/ephor`.

**Acceptance criteria:**
- [x] The provider builds as a Go 1.25+ module under `terraform-provider/`, independent of the Rust workspace.
- [x] The provider type name is `ephor`; the server uses protocol version 6 and the confirmed provider address.
- [x] The initial provider registers no resources or data sources and makes no network requests.

**Verification:**
- [x] `go mod tidy`
- [x] `go fmt ./...`
- [x] `go build ./...`
- [x] `go vet ./...`
- [x] `go test ./...`

**Dependencies:** None

**Files likely touched:**
- `terraform-provider/go.mod`
- `terraform-provider/go.sum`
- `terraform-provider/main.go`
- `terraform-provider/internal/provider/provider.go`
- `terraform-provider/internal/provider/provider_test.go`

**Estimated scope:** Medium

## Task 2: Building the secure Ephor HTTP client

**Status:** Complete

**Description:** Implement endpoint validation and the shared HTTP client, including safe transport defaults, request contexts, timeout, and redirect rejection.

**Acceptance criteria:**
- [x] HTTPS is required for non-loopback endpoints; plain HTTP is limited to loopback.
- [x] Invalid endpoint URLs and redirects are rejected without exposing credential or response data.
- [x] Requests use a bounded timeout and honor caller cancellation.

**Verification:**
- [x] `go test ./internal/ephor`
- [x] `go vet ./...`
- [x] Tests use only local `httptest.Server` instances.

**Dependencies:** Task 1

**Files likely touched:**
- `terraform-provider/internal/ephor/client.go`
- `terraform-provider/internal/ephor/client_test.go`

**Estimated scope:** Small

## Task 3: Implementing local session and CSRF handling

**Status:** Complete

**Description:** Add the existing Ephor email/password login flow, retain the returned cookie and CSRF token in memory, and apply them to subsequent API requests.

**Acceptance criteria:**
- [x] Login uses `POST /api/v1/auth/login`; credentials are never written to Terraform state or emitted in logs/diagnostics.
- [x] Authenticated mutations send the session cookie, matching `Origin`, and `X-CSRF-Token`.
- [x] Login failures and rate limits produce sanitized errors; no automatic retries occur.

**Verification:**
- [x] `go test ./internal/ephor`
- [x] `go test ./...`
- [x] Tests cover cookie reuse, CSRF/Origin headers, failure statuses, and secret sentinels in diagnostics/logs.

**Dependencies:** Task 2

**Files likely touched:**
- `terraform-provider/internal/ephor/client.go`
- `terraform-provider/internal/ephor/auth.go`
- `terraform-provider/internal/ephor/auth_test.go`
- `terraform-provider/internal/ephor/client_test.go`

**Estimated scope:** Medium

## Checkpoint: After Tasks 1–3

- [x] `go fmt ./...`, `go vet ./...`, and `go test ./...` pass.
- [x] `go build ./...` passes with Go 1.25.14.
- [x] The session and CSRF tests demonstrate that secrets are not exposed.
- [x] Review the auth/client boundary before provider configuration is wired to it.

## Task 4: Wiring provider configuration to the authenticated client

**Status:** Complete

**Description:** Resolve the endpoint from the provider attribute or `EPHOR_ENDPOINT`, read credentials only from `EPHOR_EMAIL` and `EPHOR_PASSWORD`, and configure the reusable client for later resources.

**Acceptance criteria:**
- [x] Explicit `endpoint` configuration takes precedence over `EPHOR_ENDPOINT`.
- [x] Credentials are absent from the provider schema and required only when provider configuration runs.
- [x] Provider configuration exposes the authenticated client to resources and returns sanitized diagnostics for missing or invalid values.
- [x] Static provider schema validation performs no network request.

**Verification:**
- [x] `go test ./internal/provider`
- [x] `go test ./...`
- [x] `go vet ./...`
- [x] `httptest.Server` verifies the provider configuration-to-login flow and sanitized failures.

**Dependencies:** Tasks 1, 2, and 3

**Files likely touched:**
- `terraform-provider/internal/provider/provider.go`
- `terraform-provider/internal/provider/provider_test.go`

**Estimated scope:** Small

## Task 5: Documenting provider usage and development

**Status:** Complete

**Description:** Add provider-specific setup guidance and update the repository's contributor and architecture docs to include the new Go module.

**Acceptance criteria:**
- [x] `terraform-provider/README.md` documents the endpoint, environment credentials, TLS/loopback rule, and Go test commands without real secrets.
- [x] `CONTRIBUTING.md` includes the Go toolchain and provider validation commands.
- [x] `docs/architecture.md` and `spec/capability-map.md` describe the separate Go provider module and approved stack consistently.

**Verification:**
- [x] `git diff --check`
- [x] Review documentation links, commands, and examples against the approved spec.

**Dependencies:** Task 4

**Files likely touched:**
- `terraform-provider/README.md`
- `CONTRIBUTING.md`
- `docs/architecture.md`
- `spec/capability-map.md`

**Estimated scope:** Medium

## Task 6: Gating provider checks in GitHub Actions

**Status:** Complete

**Description:** Extend the CI change detector and CI Gate with a Go job that validates the provider module only when its files change.

**Acceptance criteria:**
- [x] The change detector computes both code and provider changes over the full changed-file list.
- [x] The Go 1.25 job runs formatting checks, `go build ./...`, `go vet ./...`, and `go test ./...` for `terraform-provider/` changes.
- [x] The CI Gate requires Go success when provider files change, while Rust-only changes do not require the Go job.

**Verification:**
- [x] `git diff --check`
- [x] The extracted classifier and gate scripts were tested with provider-only, Rust-only, provider-README-only, mixed, and Go-job-failure cases in a temporary Git repository. The actual GitHub Actions runner will validate the workflow on a PR.

**Dependencies:** Task 4

**Files likely touched:**
- `.github/workflows/ci.yml`

**Estimated scope:** Small

## Checkpoint: After Tasks 4–6

- [x] All core-auth spec success criteria are met.
- [x] Go unit tests and static checks pass.
- [x] Documentation matches the implemented provider contract.
- [x] Local CI classifier/gate simulations confirm provider and Rust-only path behavior.
- [x] No local Terraform configuration, state, credentials, or apply was created.
