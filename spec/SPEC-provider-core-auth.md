# Spec: Ephor Terraform Provider — `provider-core-auth` — V1

Status: Approved

Capability: `provider-core-auth` in the [capability map](./capability-map.md)

## Objective

Build the foundation of the Ephor Terraform provider: its provider configuration, a reusable Ephor API client, and authentication through Ephor's existing local-login flow. The provider lets administrators manage Ephor configuration declaratively; this module establishes the safe connection used by the later resource modules.

Success means a configured provider can authenticate against Ephor, pass its in-memory session to future resources, and do so with unit tests that never contact a real Ephor, GitLab, GitHub, or identity-provider instance.

## Tech Stack

| Area | Decision |
|---|---|
| Language | Go 1.25.0 or later |
| Terraform framework | `terraform-plugin-framework` v1.19.0 |
| Terraform CLI baseline | 1.11 or later; later resource modules use write-only attributes for secrets |
| Module layout | Independent Go module under `terraform-provider/`, separate from the Rust workspace |
| HTTP and tests | Go standard library (`net/http`, `net/http/httptest`, `testing`) |

The v1.19.0 framework release declares Go 1.25.0 in its tagged `go.mod`. Terraform write-only resource attributes require Terraform 1.11 or later. These requirements do not make the core-auth unit tests depend on a Terraform executable.

## Commands

Run from `terraform-provider/`:

```text
go fmt ./...
go build ./...
go vet ./...
go test ./...
```

CI runs the formatter and fails if it changes tracked Go files, then runs `go vet ./...` and `go test ./...`. Unit tests do not require Terraform CLI, Ephor credentials, or network access outside the local test server.

## Project Structure

```text
terraform-provider/
  go.mod
  go.sum
  main.go                         # Terraform provider server entry point
  internal/
    provider/
      provider.go                 # Provider metadata, schema, and configuration
      provider_test.go
    ephor/
      client.go                   # Shared HTTP client and request handling
      auth.go                     # Ephor local login and session/CSRF handling
      auth_test.go
```

Keep tests beside the package they exercise. Add no acceptance-test suite or live-service fixtures in this module.

## Provider and API Contract

Provider type name: `ephor`. Provider server address: `registry.terraform.io/tchebychev/ephor`. Registry publishing remains out of scope.

```hcl
provider "ephor" {
  endpoint = "http://localhost:8080"
}
```

- `endpoint` is an optional provider attribute; `EPHOR_ENDPOINT` is its environment fallback. An explicit provider attribute takes precedence.
- Credentials are read only from `EPHOR_EMAIL` and `EPHOR_PASSWORD`. Do not add credential fields to the Terraform provider schema.
- During provider configuration for `plan` or `apply`, authenticate once through `POST /api/v1/auth/login`. The provider's `Configure` method makes the client available to later resources. Static `terraform validate` must not make a network request.
- Use only Ephor's existing local email/password login. The login response supplies an opaque session cookie and a CSRF token. Keep both in process memory; send the cookie on same-origin requests and send both `Origin` and `X-CSRF-Token` on every mutating request.
- The configured endpoint is the Ephor server base URL; the client adds `/api/v1`. Require HTTPS for non-loopback hosts. Permit plain HTTP only for loopback development/testing. Reject URLs containing user info, query, or fragment, and reject redirects so credentials cannot be forwarded to another endpoint.
- Use request contexts and a bounded 30-second timeout. Do not automatically retry login or mutation requests; surface rate limits and other failures as actionable, sanitized Terraform diagnostics.
- Diagnostics may identify a safe error category or HTTP status, but must not include credentials, cookies, CSRF values, request/response bodies, or headers.
- Local authentication must be enabled on the Ephor instance and the account must have the necessary Ephor roles. This module does not add a new server-side authentication mechanism.

## Security Model

| Boundary / asset | Abuse case | Required control |
|---|---|---|
| Endpoint configuration and environment credentials | A wrong or malicious endpoint receives administrator credentials | Treat the configured Ephor endpoint as trusted operator input; require TLS except for loopback and reject redirects |
| Credentials and session material | Password, cookie, or CSRF token leaks through Terraform state, logs, diagnostics, or test output | Credentials are environment-only; session material stays in memory; never log or serialize secret values |
| Mutating API calls | A request bypasses Ephor's session CSRF checks | Send the session cookie, matching `Origin`, and session-bound `X-CSRF-Token` |
| Remote API behavior | A hung endpoint or automatic retries prolongs exposure or repeats a mutation | Context-aware bounded requests; no automatic retries; sanitize remote errors |

Terraform configurations executed while `EPHOR_EMAIL` and `EPHOR_PASSWORD` are present must be trusted. The endpoint is an administrative target selected by the operator.

## Code Style

- Follow idiomatic Go and `gofmt`; use short lowercase package names and descriptive exported identifiers.
- Keep provider-framework integration in `internal/provider` and Ephor HTTP/auth behavior in `internal/ephor`.
- Use table-driven standard-library tests named `Test<Provider>_<Behavior>`. Assert that failures do not expose sentinel credential or session values.
- Wrap internal errors with operation context, then map them to sanitized Terraform diagnostics:

  ```go
  if err != nil {
      return fmt.Errorf("create Ephor request: %w", err)
  }
  ```

- Do not log raw API payloads.
- Keep the HCL interface small: the provider block configures the endpoint, while secrets remain outside Terraform configuration.

## Testing Strategy

- Use Go's standard `testing` package and `httptest.Server`; every HTTP test targets its local fake server.
- Cover provider endpoint resolution and validation, missing environment credentials, successful local login, cookie reuse, CSRF and `Origin` headers on mutations, authentication failures, rate limiting, rejected redirects, and non-loopback HTTP rejection.
- Assert credentials, cookies, CSRF values, and fake response bodies containing sentinels never appear in diagnostics or logs.
- No real API, GitLab/GitHub/IdP, or demo-instance calls; no acceptance tests, Terraform state, or `terraform apply`.
- No numeric coverage threshold in V1; every behavior in the list above must have a focused test.

## CI

Add a Go job to `.github/workflows/ci.yml` using Go 1.25. Run it when files under `terraform-provider/` change, and make the CI Gate require its success for those changes. Rust-only changes must not require the Go job. The job checks formatting, runs `go vet ./...`, and runs `go test ./...`.

## Boundaries

- **Always**
  - Keep credentials out of Terraform configuration, state, logs, diagnostics, fixtures, and committed files.
  - Use only the Ephor local-session flow and enforce the session's CSRF requirements.
  - Use local mock HTTP servers for all unit tests.
  - Keep the Go module independent from the Rust workspace.
- **Ask first**
  - Add dependencies beyond the approved Terraform Plugin Framework and Go standard library.
  - Change the authentication contract, add a server-side auth mechanism, or expand this module into resource implementation.
  - Change CI beyond the approved Go job and its conditional CI Gate requirement.
- **Never**
  - Commit real credentials or session material, or print them in logs/test output.
  - Use API tokens as a fallback authentication path.
  - Make unit tests call real services or create a local Terraform configuration/state or run `terraform apply`.
  - Disable TLS verification or follow redirects while authenticating.

## Success Criteria

1. The isolated module builds and tests with Go 1.25+ and Terraform Plugin Framework v1.19.0.
2. Provider configuration resolves the endpoint using the documented precedence and reads credentials only from the documented environment variables.
3. Login creates a reusable in-memory session client; subsequent mutating requests send the matching cookie, `Origin`, and CSRF token.
4. Invalid configuration, missing credentials, login failures, rate limits, redirects, and unsafe HTTP endpoints produce clear diagnostics without revealing secret or response-body content.
5. `go fmt ./...`, `go vet ./...`, and `go test ./...` pass; tests make no calls beyond local fake servers.
6. CI runs and gates Go validation for provider changes without making Go a requirement for Rust-only changes.
7. No Terraform configuration, state, real credential, or apply is created as part of this module.

## Out of Scope (Deferred)

- Resources and data sources in `org-access`, `scm-integrations`, `security-config`, `identity-config`, `project-config`, and `scan-schedules`; each has its own module spec.
- API-token creation/management, new server-side authentication endpoints, and authentication through OIDC/LDAP.
- Acceptance tests against Ephor or upstream GitLab/GitHub/IdP services.
- Local `.tf` configuration, Terraform state, real credentials, and `terraform apply`.
- Terraform Registry publishing and release automation.

## Open Questions

None. The user approved the V1 scope, authentication method, Go minimum, Terraform baseline, Go CI job, and provider server address.

## References

- [Terraform Plugin Framework v1.19.0 release](https://github.com/hashicorp/terraform-plugin-framework/releases/tag/v1.19.0) and its [tagged `go.mod`](https://raw.githubusercontent.com/hashicorp/terraform-plugin-framework/v1.19.0/go.mod).
- [HashiCorp provider configuration documentation](https://developer.hashicorp.com/terraform/plugin/framework/providers).
- [HashiCorp unit testing documentation](https://developer.hashicorp.com/terraform/plugin/testing/unit-testing).
- [Terraform write-only arguments](https://developer.hashicorp.com/terraform/plugin/framework/resources/write-only-arguments).
- Go standard-library APIs: [`http.Client`](https://pkg.go.dev/net/http#Client) (timeouts and redirect policy), [`Request.AddCookie`](https://pkg.go.dev/net/http#Request.AddCookie), [`Response.Cookies`](https://pkg.go.dev/net/http#Response.Cookies), [`URL.JoinPath`](https://pkg.go.dev/net/url#URL.JoinPath), [`IP.IsLoopback`](https://pkg.go.dev/net#IP.IsLoopback), and [`httptest`](https://pkg.go.dev/net/http/httptest).
- Ephor's current [login response](../crates/ephor-server/src/routes/auth.rs), [session and CSRF middleware](../crates/ephor-server/src/middleware.rs), and [API-token scope](../crates/ephor-server/src/routes/tokens.rs).
