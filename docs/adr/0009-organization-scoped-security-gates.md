# ADR 0009: Organization-owned, composable Security Gates

- **Status**: Superseded in part by ADR 0011
- **Date**: 2026-12-21

## Context

The existing Security Gate policy is a single minimum-severity value at the organization or project level. It cannot express different thresholds for SAST, SCA, and Secrets, combine thresholds with alert-count limits, or let administrators name reusable policies.

Security Gate definitions and assignments must remain isolated by organization. The policy language must also stay bounded and deterministic; evaluating arbitrary expressions from administrator input would add unnecessary execution and validation complexity.

## Decision

- Each **Organization** owns named Security Gates, including one default Gate. A **Project** inherits that default unless an Admin assigns a project-specific Gate.
- A Gate is a non-empty list of typed conditions:
  - `severity_threshold` fails when an open, untriaged alert in the selected pillar reaches or exceeds the configured severity.
  - `maximum_alerts` fails when the open, untriaged alert count for an exact pillar and severity exceeds the configured maximum. Only the excess count contributes to `blocking_alerts`.
  - Conditions are combined with OR semantics: any violated condition fails the Gate.
- Existing organizations receive a default Gate seeded from their previous scalar threshold; a new organization defaults to `HIGH` across all three pillars. Existing project scalar overrides continue to evaluate as legacy synthetic Gates until replaced with a named Gate.
- Organization Admins alone can create, edit, delete, choose the organization default, or assign a Gate to a Project. A Gate cannot be deleted while it is the organization default or assigned to a Project. SecurityLeads may read Gate definitions but cannot change Gate policy.
- ScanRun verdicts record the policy used when the scan is processed. The live Alert overview evaluates alerts against the currently assigned Gate; changing a Gate does not rewrite historical ScanRun verdicts.
- The scalar `quality_gate_min_severity` API fields remain for compatibility. New clients should use `default_security_gate_id`, `security_gate_id`, and the named Gate contract.

## Considered Options

- **Keep one scalar severity threshold**: Preserves the existing model but cannot represent pillar-specific policy, count limits, or reusable named Gates.
- **Evaluate arbitrary user expressions**: More flexible, but requires a larger language, more complicated validation, and additional risks around policy interpretation. Rejected in favor of a small allowlisted condition set.
- **Share Gates across organizations**: Could reduce duplicated configuration, but introduces cross-organization ownership and authorization concerns without a current requirement.

## Consequences

- The database adds organization-owned Gate records and explicit organization-default and project-override references. The migration preserves existing scalar policies.
- Gate conditions are validated at the API boundary, and organization ownership is enforced by both API checks and database foreign keys.
- Organization Admins must reassign a default or project override before deleting its Gate.
- Live Gate status can change immediately when policy or assignment changes, while a ScanRun retains its recorded verdict until its own lifecycle is recalculated by existing triage behavior or a later scan.
