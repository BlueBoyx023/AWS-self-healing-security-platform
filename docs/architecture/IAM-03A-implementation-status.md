# IAM-03A Implementation Status

**Purpose:** Distinguish the IAM-03A approved architecture from the current repository implementation.

## Current implementation

The repository contains a synchronous Python orchestrator. The default `IdempotencyStore` is in memory and process-local. The local flow includes event validation, application-level bucket allowlist checks, S3 remediation, verification, audit logging, and metrics. AWS-facing behavior is tested with mocked clients; this does not demonstrate deployed AWS IAM authorization or distributed coordination.

## Approved architecture decisions

- **D-01 — Mandatory human approval:** Every remediation operation requires explicit human approval. This is an approved design decision and is **not implemented** in the current repository workflow.
- **D-09 — Bucket reservation during approval:** The per-bucket reservation is held during the bounded approval period, is bound to a lease generation, and must be released conditionally. This is an approved design decision and is **not implemented** in the current in-memory idempotency flow.
- **Step Functions Standard:** The approved architecture makes Step Functions Standard the sole workflow controller. The repository's current synchronous orchestrator is not that deployed workflow.

## Planned, not implemented

- Durable DynamoDB event, attempt, reservation, proposal, approval, grant, and evidence state.
- Atomic DynamoDB claims, approval transitions, grant activation/consumption, fencing, takeover, and finalization.
- The Step Functions Standard workflow and its protected execution and invocation permissions.
- The human approval service, callback token custody, authenticated approver checks, and approval audit trail.
- Separate Lambda execution roles and validated least-privilege IAM policies for the proposed components.
- Live AWS authorization, callback, concurrency, and recovery validation.

This status note records the distinction between the current implementation and the approved design. It does not assert that the planned controls are deployed or tested.
