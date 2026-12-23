# Implementation Plan: Ephor Terraform Provider — `provider-core-auth`

Source spec: [SPEC-provider-core-auth.md](../spec/SPEC-provider-core-auth.md)

Status: Complete — all planned core-auth tasks are implemented and locally verified.

## Overview

Implement the approved core-auth module as an isolated Go provider module, then connect it to Ephor's existing local-login API, document its contributor-facing setup, and gate its unit tests in CI. No resources, live service tests, local Terraform configuration, or state are part of this plan.

## Architecture Decisions

- Keep the Go module under `terraform-provider/`, separate from the Rust workspace.
- Use Go 1.25+ and Terraform Plugin Framework v1.19.0; use Terraform CLI 1.11+ as the provider-wide baseline.
- Configure the provider with `endpoint`/`EPHOR_ENDPOINT`; read login credentials only from `EPHOR_EMAIL` and `EPHOR_PASSWORD`.
- Use only Ephor's local login, retaining the session cookie and CSRF token in process memory.
- Set the provider server address to `registry.terraform.io/tchebychev/ephor`; publishing to the Registry remains deferred.
- Test HTTP behavior only against `httptest.Server`. Add a Go CI job that runs only for `terraform-provider/` changes and is conditionally required by the CI Gate.
- During implementation, use focused tests first, then implement each task in order. Do not create Terraform configuration, state, real credentials, or run `terraform apply`.

## Task List

Detailed acceptance criteria, verification commands, dependencies, and files are recorded in [todo.md](./todo.md).

### Phase 1: Provider Foundation

- [x] Task 1: Scaffold the isolated Go provider module and server.
- [x] Task 2: Build and test the secure Ephor HTTP client.
- [x] Task 3: Implement and test local session and CSRF handling.

### Checkpoint: Authentication Foundation

- [x] Formatting, `go vet`, and all Go unit tests pass.
- [x] The module builds under the declared Go 1.25 baseline.
- [x] Mocked tests cover session cookies, CSRF/Origin headers, and secret-safe errors.
- [x] Review the client/auth boundary before wiring it into provider configuration.

### Phase 2: Integration and Delivery

- [x] Task 4: Wire provider configuration to the authenticated client.
- [x] Task 5: Document provider usage and repository development commands.
- [x] Task 6: Add conditional Go validation to GitHub Actions and the CI Gate.

### Checkpoint: Complete

- [x] All spec success criteria are met.
- [x] Go checks pass locally with Go 1.25.14.
- [x] CI Gate requires the Go job only when provider files change.
- [x] No Terraform configuration, state, real credentials, or apply was created.

## Risks and Mitigations

| Risk | Impact | Mitigation |
|---|---|---|
| Go and Terraform are not installed in the current environment | Local Go checks cannot run until the toolchain is available | After adding the Go manifest, install/configure Go 1.25 only if needed for validation; CI also installs Go 1.25. Unit tests do not require Terraform CLI. |
| The CI change detector currently stops at the first non-documentation file | A mixed change could miss a later `terraform-provider/` path and skip Go tests | Compute `code_changed` and `go_changed` while scanning the complete changed-file list; do not short-circuit before the Go path is checked. |
| Ephor requires session-bound CSRF and a matching Origin on mutations | Provider mutations fail or weaken server-side protections if headers are omitted | Test the full login-to-mutation flow against a local `httptest.Server`. |
| Environment credentials could be sent to an unintended endpoint | Administrative credentials could be disclosed | Validate the endpoint, require TLS except for loopback, reject redirects, and document that credentialed Terraform configurations must be trusted. |

## Open Questions

None. The provider server address and all spec-level choices are confirmed.
