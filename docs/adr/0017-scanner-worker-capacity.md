# ADR 0017: Report Scanner Worker Capacity

- **Status**: Accepted
- **Date**: 2026-12-29

## Context

The Administration scanner view previously inferred workers only from running ScanJobs. An idle scanner process had no persistent record, so the UI could not distinguish an empty worker pool from available workers waiting for jobs. A scanner process has one `worker_id` and may execute multiple ScanJobs concurrently, so counting process IDs alone does not represent the capacity available to the queue.

## Decision

- Each `--role scanner` process registers its `worker_id`, configured concurrency, heartbeat, and lease expiration in PostgreSQL. It refreshes the lease periodically, capping the heartbeat interval at one third of the lease timeout, and removes its registration on graceful shutdown; crashed processes disappear from the live pool when their lease expires.
- Report capacity in concurrent execution slots. `active_slots` counts running scanner queue leases held by live processes, `total_slots` sums the configured concurrency of live processes, and `waiting_slots` is `total_slots - active_slots`.
- Return these counts as `scanner_worker_pool` on the existing organization ScanJobs response. The pool counts are instance-wide; the `items` list remains scoped to the selected Organization. The Administration UI shows the three capacity counts rather than listing worker IDs.
- Continue to require the selected Organization's `Admin` role for the endpoint and page.
- Scanner registry migration 0039 must remain deployable on installations that recorded migration 0038 before its public reference inventory backfill was appended. Before SQLx validates later migrations, the migrator repairs only the two known original 0038 checksums (LF and CRLF); additive migration 0040 then reapplies the idempotent backfill.

## Alternatives Considered

- **Count only workers holding active ScanJobs**: this cannot distinguish idle capacity from a pool with no scanner processes.
- **Count scanner processes instead of concurrency slots**: this hides capacity when one process can execute more than one ScanJob at a time.
- **Discover worker processes from the API host**: this does not work reliably when scanner processes run in separate containers or hosts.

## Consequences

- A new PostgreSQL registry stores live scanner process heartbeats and capacity. Expired registrations are excluded and cleaned during later heartbeats.
- Capacity is eventually consistent and may include a worker until its configured lease expires (300 seconds by default).
- The endpoint exposes instance-wide capacity to an Admin of the selected Organization, while its ScanJob list remains Organization-scoped.
- Unknown migration checksum mismatches still fail; only the two recorded original checksum variants for migration 0038 are repaired.
