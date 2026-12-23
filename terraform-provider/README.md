# Ephor Terraform Provider

The provider configures Ephor through its server API. Its current foundation implements provider configuration and local-session authentication; the resource and data-source modules are planned separately in [`spec/capability-map.md`](../spec/capability-map.md).

## Requirements

- Go 1.25 or later.
- Terraform CLI 1.11 or later. Later resource modules use write-only arguments for secrets.
- Local authentication enabled on the Ephor server and an account with the roles required by the resources being managed.

The provider server address is `registry.terraform.io/tchebychev/ephor`. Registry publishing is not yet configured.

## Configuration

```hcl
provider "ephor" {
  endpoint = "http://localhost:8080"
}
```

`endpoint` is optional when `EPHOR_ENDPOINT` is set in the provider process environment. An explicit `endpoint` attribute takes precedence over that environment variable.

Set `EPHOR_EMAIL` and `EPHOR_PASSWORD` in the provider process environment. Credentials are not provider attributes; do not put them in Terraform configuration or source control. The provider uses Ephor's existing local login and keeps the returned session cookie and CSRF token in process memory.

Use HTTPS for non-loopback endpoints. Plain HTTP is permitted only for loopback development, such as `localhost`. The provider rejects redirects and does not disable TLS verification.

## Development and Tests

Run from this directory:

```bash
go fmt ./...
go build ./...
go vet ./...
go test ./...
```

Unit tests use `httptest.Server` and do not contact an Ephor instance, GitLab, GitHub, or an identity provider. No Terraform configuration, state, real credentials, or `terraform apply` is needed to run them.

See the [core-auth specification](../spec/SPEC-provider-core-auth.md) for the module contract and security boundaries.
