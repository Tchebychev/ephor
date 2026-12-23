# Capability Map: Terraform Provider for Ephor

| Module ID | Responsibility | Depends on |
|---|---|---|
| `provider-core-auth` | Terraform provider configuration, Ephor API client, local login using environment-provided credentials, in-memory session cookie and CSRF handling, diagnostics, and secret-safe state behavior | — |
| `org-access` | Organizations, local users, organization membership, teams, and role assignments | `provider-core-auth` |
| `scm-integrations` | GitLab and GitHub integration configuration inside Ephor, including connection discovery and import operations; no provisioning or mutation of upstream SCM resources | `provider-core-auth`, `org-access` |
| `security-config` | Security Gates, registry configuration, retention policy, and outbound webhook configuration | `provider-core-auth`, `org-access` |
| `identity-config` | OIDC and LDAP/AD configuration inside Ephor; no identity-provider provisioning | `provider-core-auth`, `org-access` |
| `project-config` | Project CRUD, tags/subpaths/default branch, project membership and team bindings, and project import/binding through configured SCM integrations | `org-access`, `scm-integrations`, `security-config` |
| `scan-schedules` | Persistent organization/project scan-schedule configuration and preview; does not launch scans | `project-config` |

Build order: `provider-core-auth` → `org-access` → `scm-integrations`, `security-config`, and `identity-config` → `project-config` → `scan-schedules`.

## Boundaries

- Provider code and unit tests live in this repository. No local Terraform configuration, state, credentials, or `terraform apply` are created as part of this work.
- Unit tests use a mocked Ephor API. They do not call GitLab, GitHub, an IdP, or the local demo instance. The supplied GitLab group and GitHub repository may be represented as fixture identifiers only.
- Authentication and integration secrets come from environment variables or write-only inputs. Raw secret values must not be persisted in Terraform state, logs, or test output.
- The provider manages Ephor-side resources only; it does not create or modify resources at GitLab, GitHub, or an identity provider.
- Runtime/data-plane objects are excluded: alerts, scan results, triage, audit logs, scan jobs, and one-off scans.
- API-token creation/management is deferred because Ephor returns the raw token only once and the provider must not persist it in state.
- `provider-core-auth` sets Go 1.25+, Terraform Plugin Framework v1.19.0, and a Terraform CLI baseline of 1.11+; the module specification records the official references.
