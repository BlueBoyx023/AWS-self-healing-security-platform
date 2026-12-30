# DDB-01A — Durable State and Transactional Persistence Architecture

**Project:** AWS Self-Healing Security Platform  
**Milestone:** DDB-01A (Design-Only)  
**Status:** Proposed architecture specification for review; **not implemented**  
**Architecture Baselines:** [IAM-03A Authorization and Durable State](IAM-03A-authorization-and-durable-state.md), [IAM-03B v1.7.1 Consolidated Security Architecture](IAM-03B-v1.7.1.md)

> [!IMPORTANT]
> This document describes a **proposed** DynamoDB persistence architecture. It does not assert that DynamoDB tables, WORM audit sinks, IAM policies, Step Functions workflows, or `LIVE` S3 remediation are implemented or deployed. `DRY_RUN` remains the only supported execution mode, and `LIVE` S3 execution remains disabled.

---

## 0. Current Repository Baseline vs. Proposed Architecture

| Area | Current Repository Implementation | DDB-01A Proposed Architecture |
|---|---|---|
| **Idempotency & Leases** | [`lambda/remediation_engine/idempotency.py`](../../lambda/remediation_engine/idempotency.py): `IdempotencyStore` uses process-local dictionaries (`_events`, `_bucket_locks`, `_proposals`, `_decision_intents`, `_decision_requests`) guarded by `threading.Lock`. | Single-table DynamoDB persistence using `TransactWriteItems`, optimistic `state_version` / `lease_epoch` / `generation` fencing, and SHA-256 hashed tokens. |
| **Orchestrator Wiring** | [`lambda/remediation_engine/orchestrator.py`](../../lambda/remediation_engine/orchestrator.py): Uses its own `_DEFAULT_IDEMPOTENCY_STORE`; calls `remediate_s3_bucket()` without `proposal_id` or `approval_grant`, failing closed at `REMEDIATION`. | Composition-root wiring sharing one durable store adapter; orchestrator remains non-authoritative and cannot mint grants. |
| **S3 Remediation** | [`lambda/remediation_engine/remediation_engine.py`](../../lambda/remediation_engine/remediation_engine.py): `remediate_s3_bucket()` raises `AuthorizationError` if `dry_run=False` or if `approval_grant`/`proposal_id` fails `consume_approval_grant()` on its own `_DEFAULT_IDEMPOTENCY_STORE`. | `DRY_RUN` only until Phase 2+ `T3`/`T3F`, WORM `AuditReceipt` verification, and an externally enforceable S3 stale-worker boundary are verified. |
| **Audit Logging** | [`lambda/remediation_engine/audit_logger.py`](../../lambda/remediation_engine/audit_logger.py): Appends JSON Lines to local `logs/audit.jsonl`. | Atomic `AuditOutbox` items committed inside each DynamoDB transaction, delivered to an independent WORM audit sink and attested by `AuditReceipt` items. |
| **Verification** | [`lambda/remediation_engine/verification_engine.py`](../../lambda/remediation_engine/verification_engine.py): `verify_s3_bucket()` checks all 4 Block Public Access flags when invoked; unreachable on current grant-blocked path. | Independent read-only verification after `T9CF` dispatch, recording verified outcomes before `T11`/`T12-R` release. |
| **Test Coverage** | [`tests/test_idempotency.py`](../../tests/test_idempotency.py), [`tests/test_approval_workflow.py`](../../tests/test_approval_workflow.py), [`tests/test_remediation_engine.py`](../../tests/test_remediation_engine.py): Local unit and thread-concurrency tests against in-memory store and mocked clients. | Three-tier validation: pure unit tests, local `TransactWriteItems` simulator tests, and isolated AWS integration + negative IAM tests. |

---

## 1. Data Model

### 1.1 Single-Table vs. Multi-Table Decision
- **Decision:** **Single-table design** (`<env>-self-healing-security-state`) in one AWS account and Region.
- **Technical justification:**
  - DynamoDB `TransactWriteItems` requires all participating items to reside in the same AWS account and Region.
  - A single table eliminates cross-table provisioning drift, simplifies least-privilege IAM table ARN scoping, and supports `dynamodb:LeadingKeys` prefix conditions if per-role key-prefix isolation is added.
  - `T0`–`T13F` and `TQ`–`TQF` transactions operate on 2 to 10 items (well below DynamoDB's 100-action / 4 MB transaction limit) and all lookups are direct `PK`+`SK` key reads.

### 1.2 Primary Key Schema & Deterministic Identifiers
- **Primary Key:** Composite key `PK` (String, Partition Key) + `SK` (String, Sort Key).
- **Identifier Construction:** Per [IAM-03B v1.7.1 §7](IAM-03B-v1.7.1.md#L300-L307), deterministic IDs use versioned, domain-separated, length-delimited SHA-256:
  `H(domain, fields...) = sha256(domain_ascii || 0x00 || (uint64_be(len(field)) || field_bytes)*)`.

| Entity | Physical `PK` | Physical `SK` | Key Attributes & Purpose |
|---|---|---|---|
| **Event** | `EVENT#<scoped_event_key>` | `STATE` | `schema_version` (`S`), `status`, `state_version`, `original_event_digest`, `current_attempt_id`, `proposal_sequence`, `owner_token_hash`, `lease_epoch`, `claimed_at`, `lease_expires_at`, `clock_epsilon`, `proposal_id` |
| **EventIdempotency** | `EVENT_IDEM#<scoped_event_key>` | `INTAKE` | `schema_version` (`S`), `original_event_digest`, `canonicalization_version`, `initial_request_id`, `attempt_id`, `current_attempt_id`, `proposal_sequence`, `intake_status`, `state_version` |
| **Proposal** | `PROPOSAL#<proposal_id>` | `STATE` | `schema_version` (`S`), `event_id` (`S`), `workflow_execution_arn` (`S`) *(proposed Option D)*, `execution_id` (`S`, UUIDv4) *(proposed Option D)*, `bucket_name` (`S`), `bucket_arn` (`S`), `account` (`S`), `region` (`S`), `action` (`S`), `context_canonical_json` (`S`), `context_digest` (`S`), `original_event_digest` (`S`), `decision_deadline` (`N`, mapped to in-memory `approval_deadline`), `bucket_lock_generation` (`N`), `status` (`S`), `state_version` (`N`), `decision_intent_id` (`S`), `expiry_intent_id` (`S`), `pending_decision` (`S`), `finalization_id` (`S`), `rejection_receipt_id` (`S`), `rejection_receipt_digest` (`S`), `expiry_receipt_id` (`S`), `expiry_receipt_digest` (`S`) *(proposed; not in source code)* |
| **Reservation** | `RESERVATION#<canonical_bucket_key>` | `LOCK` | `schema_version` (`S`), `proposal_id` (`S`), `generation` (`N`), `owner_token_hash` (`S`), `context_digest` (`S`), `deadline` (`N`: `decision_deadline` in `HELD` / `grant_expires_at` in `APPROVED_HOLD`), `status` (`S`: `HELD`, `EXPIRY_AUDIT_PENDING`, `APPROVAL_EXPIRY_AUDIT_PENDING`, `APPROVED_HOLD`, `EXECUTING`, `GRANT_EXPIRY_AUDIT_PENDING`, `REVOCATION_AUDIT_PENDING`, `REVOKED_HOLD`, `RELEASE_AUDIT_PENDING`, `QUARANTINE_RELEASE_AUDIT_PENDING`, `RELEASED`), `state_version` (`N`), `old_reservation_version` (`N`), `expiry_intent_id` (`S`), `grant_id` (`S`), `execution_id` (`S`), `revocation_id` (`S`), `terminal_receipt_id` (`S`, bound in `T11-V1..V6` to the terminal-outcome `AuditReceipt`), `release_id` (`S`), `release_audit_id` (`S`), `release_payload_digest` (`S`), `release_receipt_id` (`S`, bound in `T12-R` to the `ReservationReleaseRequested` `AuditReceipt`), `release_receipt_digest` (`S`), `finalization_id` (`S`), `quarantine_release_id` (`S`), `quarantine_release_audit_id` (`S`), `quarantine_release_payload_digest` (`S`), `quarantine_release_receipt_digest` (`S`), `quarantine_release_finalization_id` (`S`) *(Phase 2+ fields proposed; not in source code)* |
| **Decision** | `DECISION#<decision_id>` | `STATE` | `schema_version` (`S`), `decision_id` (`S`), `proposal_id` (`S`), `event_id` (`S`), `decision` (`S`: `APPROVE`/`REJECT`), `authenticated_subject_ref` (`S`), `bucket_name` (`S`), `generation` (`N`), `deadline` (`N`), `context_digest` (`S`), `request_idempotency_key` (`S`), `status` (`S`), `state_version` (`N`), `finalization_id` (`S`), `rejection_receipt_id` (`S`), `rejection_receipt_digest` (`S`), `expiry_intent_id` (`S`), `expiry_receipt_id` (`S`), `expiry_receipt_digest` (`S`) *(expiry fields proposed; not in source code)* |
| **ExpiryIntent** | `EXPIRY#<expiry_id>` | `STATE` | `schema_version` (`S`), `proposal_id` (`S`), `decision_id` (`S`, optional) *(proposed; not in source code)*, `grant_id` (`S`, optional — set on `T7`/`T12-G` grant expiry) *(proposed)*, `event_id` (`S`), `bucket_name` (`S`), `generation` (`N`), `deadline` (`N`), `context_digest` (`S`), `payload_digest` (`S`) *(required on `T7`)*, `request_idempotency_key` (`S`), `status` (`S`), `state_version` (`N`), `finalization_id` (`S`), `expiry_receipt_id` (`S`), `expiry_receipt_digest` (`S`) *(proposed; not in source code)* |
| **AuditOutbox** | `AUDIT#<audit_id>` | `OUTBOX` | `schema_version` (`S`), `audit_id`, `event_type`, `object_id`, `state_version`, `payload_digest`, `canonical_payload`, `delivery_state` (`PENDING`, `DELIVERED`), `archived_at` (`N`), `archive_sink_id` (`S`), `archive_object_key` (`S`), `archive_record_version` (`S`), `archive_receipt_id` (`S`), `archive_payload_digest` (`S`) *(archive metadata Phase 2+, B2B-3; not in source code)* |
| **Grant** *(Phase 2+)* | `GRANT#<grant_id>` | `STATE` | `schema_version` (`S`), `grant_id` (`S`), `proposal_id` (`S`), `decision_id` (`S`), `bucket_name` (`S`), `context_digest` (`S`), `grant_token_hash` (`S`), `grant_expires_at` (`N`), `generation` (`N`), `owner_token_hash` (`S`), `issuer_principal` (`S`), `issuer_version` (`S`), `grant_issued_key_id` (`S`), `grant_issued_key_version` (`S`), `policy_version` (`S`), `policy_digest` (`S`), `requested_ttl` (`N`), `max_ttl` (`N`), `effective_ttl` (`N`), `approval_receipt_id` (`S`), `approval_receipt_digest` (`S`), `grant_issued_receipt_id` (`S`), `grant_issued_receipt_digest` (`S`), `execution_id` (`S`), `workflow_execution_arn` (`S`), `status` (`ISSUANCE_AUDIT_PENDING`, `AVAILABLE`, `CONSUMED`, `REVOCATION_AUDIT_PENDING`, `REVOKED`, `GRANT_EXPIRY_AUDIT_PENDING`, `EXPIRED`), `grant_consumed` (`BOOL`), `state_version` (`N`) |
| **PolicyVersion** *(Phase 2+)* | `POLICY_VERSION#<policy_version>` | `IMMUTABLE` | `schema_version` (`S`), `policy_version` (`S`), `policy_digest` (`S`), `requested_ttl_min` (`N`), `requested_ttl_max` (`N`), `max_grant_lifetime` (`N`), `ttl_calculation_version` (`S`), `time_model_version` (`S`), `immutable` (`BOOL`: `true`) |
| **AuditReceipt** *(Phase 2+)* | `AUDIT_RECEIPT#<audit_id>` | `VERIFIED` | `schema` (`S`: `iam03b-audit-receipt-v1`), `schema_version` (`S`: `"iam03b-v1"` on new Phase 2+ receipts; legacy immutable receipts without `schema_version` remain allowlisted), `audit_id` (`S`), `event_type` (`S`), `object_id` (`S`), `decision_id` (`S`/null), `proposal_id` (`S`), `generation` (`N`), `context_digest` (`S`), `authenticated_subject_ref` (`S`/null), `payload_digest` (`S`), `manifest_digest` (`S`), `receipt_digest` (`S`), `signature_digest` (`S`), `signing_key_id` (`S`), `signing_key_version` (`S`), `signature_algorithm` (`S`), `verification_profile` (`S`: `SIGNED_MANIFEST_V1`), `verifier_id` (`S`), `verifier_version` (`S`), `verification_result` (`S`: `VERIFIED`), `sink_account` (`S`), `sink_region` (`S`), `sink_id` (`S`), `sink_object_key` (`S`), `sink_record_version` (`S`), `sink_acceptance_time` (`S`), `status` (`S`: `VERIFIED`), immutable (no TTL) |
| **TrustControl** *(Phase 2+)* | `TRUST#ISSUER#<principal>#<ver>` / `TRUST#AUDIT_KEY#<key_id>#<ver>` | `CONTROL` | `schema_version` (`S`), `status` (`ACTIVE`, `QUARANTINE_AUDIT_PENDING`, `QUARANTINED`), `state_version`, `quarantine_id` |
| **RecoveryRequest** *(Phase 2+)* | `RECOVERY#<recovery_id>` | `STATE` | `schema_version` (`S`), `recovery_id`, `old_proposal_id`, `new_proposal_id`, `old_generation`, `new_generation`, `old_reservation_version` (`RV`), `recovery_payload_digest`, `status` (`RECOVERY_AUDIT_PENDING`, `AUDIT_CONFIRMED`), `recovery_state_version` (`RCV`), `finalization_id`, `recovery_auth_receipt_id`, `takeover_receipt_id` |
| **RevocationIntent** *(Phase 2+)* | `REVOCATION#<rev_id>` | `STATE` | `schema_version` (`S`), `revocation_id` (`S`), `grant_id` (`S`), `proposal_id` (`S`), `decision_id` (`S`), `generation` (`N`), `context_digest` (`S`), `reason_code` (`S`), `policy_version` (`S`), `request_time_status` (`S`), `payload_digest` (`S`), `status` (`S`: `PENDING`, `AUDIT_CONFIRMED`), `state_version` (`N`), `finalization_id` (`S`), `grant_revoked_receipt_id` (`S`), `grant_revoked_receipt_digest` (`S`) |
| **Execution** *(Phase 2+)* | `EXECUTION#<execution_id>` | `STATE` | `schema_version` (`S`), `execution_id`, `workflow_execution_arn`, `grant_id`, `proposal_id`, `decision_id`, `generation`, `context_digest`, `action_digest`, `status` (`CLAIM_AUDIT_PENDING`, `READY`, `DRY_RUN_COMPLETED`, `EXECUTION_VERIFIED`, `EXECUTION_FAILED`, `OUTCOME_UNKNOWN`, `RECONCILIATION_PENDING`), `state_version` |
| **EXEC_ID** *(proposed Option D)* | `EXEC_ID#<execution_id>` | `RESERVE` | `schema_version` (`S`), `execution_id` (`S`, UUIDv4), `proposal_id` (`S`), `workflow_execution_arn` (`S`), `event_id` (`S`), `bucket_name` (`S`), `bucket_lock_generation` (`N`), `context_digest` (`S`), `status` (`S`: `RESERVED`), immutable (no TTL) *(not in source code)* |
| **TXN_COMMIT** *(Phase 2+, proposed)* | `TXN_COMMIT#<execution_id>` | `T6` | `schema_version` (`S`), `execution_id` (`S`), `workflow_execution_arn` (`S`), `grant_id` (`S`), `proposal_id` (`S`), `decision_id` (`S`), `generation` (`N`), `context_digest` (`S`), `claim_audit_id` (`S`), `client_request_token` (`S`), `txn_payload_digest` (`S`), `checked_issuer_trust_version` (`N`), `checked_audit_key_trust_version` (`N`), `committed_marker` (`BOOL`: `true`), immutable (no TTL) *(not in source code)* |
| **QuarantineRelease** *(Phase 2+, proposed B7)* | `QUARANTINE_RELEASE#<qrid>` | `STATE` | `schema_version` (`S`), **Immutable:** `quarantine_release_id` (`S`), `quarantine_id` (`S`), `old_release_id` (`S`), `old_release_audit_id` (`S`), `old_proposal_id` (`S`), `old_generation` (`N`), `old_reservation_version` (`N`), `quarantine_release_audit_id` (`S`), `quarantine_release_payload_digest` (`S`). **Mutable:** `status` (`S`: `PENDING`, `AUDIT_CONFIRMED`), `state_version` (`N`: `1` → `2`), `finalization_id` (`S`), `quarantine_release_receipt_digest` (`S`) *(not in source code)* |
| **WITNESS_NONCE** *(Phase 2+, proposed B7)* | `WITNESS_NONCE#<request_nonce>` | `CONSUMED` | `schema_version` (`S`), `request_nonce` (`S`), `witness_id` (`S`), `witness_key_version` (`S`), `variant_id` (`S`), `operation_id` (`S`), `txn_payload_digest` (`S`), `expires_at` (`N`), `consumed_at` (`N`), immutable (no TTL) *(not in source code)* |
| **REVOCATION_POLICY** *(Phase 2+, B2B-1)* | `REVOCATION_POLICY#<policy_version>` | `IMMUTABLE` | `schema_version` (`S`), `policy_version` (`S`), `policy_digest` (`S`), `allowed_trigger_categories` (`L`), `allowed_requester_role_classes` (`L`), `scope` (`S`), `emergency_use_rules` (`M`), `immutable` (`BOOL`: `true`), no TTL *(not in source code)* |
| **TRUST_INCIDENT** *(Phase 2+, B2B-1)* | `TRUST_INCIDENT#<quarantine_id>` | `STATE` | `schema_version` (`S`), `quarantine_id` (`S`), `target_type` (`S`: `ISSUER`\|`AUDIT_KEY`), `target_id` (`S`), `target_version` (`S`/`N`), `request_id` (`S`), `incident_id` (`S`), `authenticated_principal` (`S`), `authorization_proof_ref` (`S`), `evidence_digest` (`S`), `prior_status` (`S`), `prior_version` (`N`), `payload_digest` (`S`), `request_time_status` (`S`), `status` (`S`: `PENDING`, `AUDIT_CONFIRMED`), `state_version` (`N`: `1` → `2`), `quarantine_receipt_id` (`S`), `quarantine_receipt_digest` (`S`), no TTL *(not in source code)* |
| **TRUST_POLICY** *(Phase 2+, B2B-1)* | `TRUST_POLICY#<policy_version>` | `IMMUTABLE` | `schema_version` (`S`), `policy_version` (`S`), `policy_digest` (`S`), `permitted_principal_classes` (`L`), `target_scope` (`S`), `incident_evidence_required` (`BOOL`), `emergency_authority_rules` (`M`), `immutable` (`BOOL`: `true`), no TTL *(not in source code)* |
| **PolicyActivation** *(Phase 2+, B2B-1)* | `POLICY#<policy_type>` | `ACTIVE` | `schema_version` (`S`), `policy_type` (`S`: `GRANT_TTL`\|`REVOCATION`\|`TRUST`\|`AUDIT_RETENTION`), `active_policy_version` (`S`), `active_policy_digest` (`S`), `state_version` (`N`), no TTL *(not in source code)* |
| **Dispatch** *(Phase 2+, B2B-1)* | `DISPATCH#<execution_id>` | `CLAIM` | `schema_version` (`S`), `dispatch_id` (`S`, `== execution_id`), `execution_id` (`S`), `owner_id` (`S`), `owner_epoch` (`N`), `generation` (`N`), `context_digest` (`S`), `action_digest` (`S`), `claim_payload_digest` (`S`), `claim_audit_id` (`S`), immutable (no TTL) *(not in source code)* |
| **DispatchPermit** *(Phase 2+, B2B-1)* | `DISPATCH_PERMIT#<execution_id>` | `PERMIT` | `schema_version` (`S`), `execution_id` (`S`), `dispatch_id` (`S`), `owner_id` (`S`), `owner_epoch` (`N`), `generation` (`N`), `permit_state` (`S`: `UNUSED` → `PERMIT_CONSUMED`), `attempt_id` (`S`), `uncertainty_marker` (`BOOL`), `state_version` (`N`: `1` → `2`), no TTL *(not in source code)* |
| **AUDIT_RETENTION_POLICY** *(Phase 2+, B2B-3)* | `AUDIT_RETENTION_POLICY#<policy_version>` | `IMMUTABLE` | `schema_version` (`S`), `policy_version` (`S`), `policy_digest` (`S`), `outbox_post_receipt_grace_seconds` (`N`: `86400`), `require_verified_receipt` (`BOOL`: `true`), `require_worm_archive` (`BOOL`: `true`), `immutable` (`BOOL`: `true`), no TTL *(not in source code)* |
| **SCHEMA_MIGRATION** *(Phase 2+, B2B-4)* | `SCHEMA_MIGRATION#<migration_id>` | `STATE` | `schema_version` (`S`), `migration_id` (`S`), `source_schema_version` (`S`), `target_schema_version` (`S`), `target_pk` (`S`), `target_sk` (`S`), `migration_payload_digest` (`S`), `status` (`S`: `PENDING`, `COMPLETED`, `FAILED`), `state_version` (`N`), no TTL *(not in source code)* |

### 1.3 Entity Relationships & Access Patterns
- **1-to-1 Intake:** `EventIdempotency` and `Event` share `<scoped_event_key>` and bind the same `original_event_digest` and `current_attempt_id`.
- **1-to-1 Active Proposal per Attempt:** `Event.proposal_id` links to `Proposal`; `Proposal.bucket_name` and `Proposal.bucket_lock_generation` bind to `Reservation`.
- **1-to-1 Per-Bucket Mutual Exclusion:** `RESERVATION#<canonical_bucket_key>/LOCK` serializes all concurrent proposals and executions for a bucket.
- **Primary Access Patterns:** All state transitions, lost-response recoveries, and status queries (`get_status`, `get_event_for_proposal`, `get_reservation_status`, `get_decision_intent`) use strongly consistent `GetItem` (`ConsistentRead=True`) by exact `(PK, SK)`—requiring **zero** GSIs or table scans in Phase 1.

### 1.4 Hot-Partition Considerations
- `EVENT#<scoped_event_key>` and `PROPOSAL#<proposal_id>` distribute evenly across partitions due to unique event/UUID keys.
- `RESERVATION#<canonical_bucket_key>` concentrates writes for a single noisy S3 bucket onto one partition key. Because `T1`–`T12` serialize per-bucket state, only one active proposal/execution per bucket progresses at a time, naturally bounding write rate; duplicate `T0` events are rejected before touching `Reservation`.

### 1.5 Normative `Reservation` Lifecycle Transition Matrix (`B2B-2`)

| Current `Reservation.status` | Transition | Resulting `Reservation.status` | Attributes Written / Removed |
|---|---|---|---|
| *(Absent)* | `T1` (`Put`) | `HELD` (`gen=1`, `SV=1`) | Sets `proposal_id`, `owner_token_hash`, `context_digest`, `deadline = decision_deadline`. |
| `HELD` | `T1X` / `T1E` | `EXPIRY_AUDIT_PENDING` | Binds `expiry_intent_id`; increments `state_version`. |
| `HELD` | `T3X` | `APPROVAL_EXPIRY_AUDIT_PENDING` | Binds `expiry_intent_id`; increments `state_version`. |
| `HELD` | `T3` | `APPROVED_HOLD` | Binds `grant_id`, `deadline = grant_expires_at`; increments `state_version`. |
| `HELD` (`Proposal IN {PENDING_APPROVAL, APPROVAL_AUDIT_PENDING, REJECTION_AUDIT_PENDING}`) | `T8E` | `HELD` (`old_gen + 1`) | Replaces `proposal_id`, `owner_token_hash`, `context_digest`, `deadline`; increments `state_version` (`11` actions for `PENDING_APPROVAL`, `14` actions for `APPROVAL_AUDIT_PENDING` / `REJECTION_AUDIT_PENDING`). |
| `APPROVED_HOLD` | `T6` | `EXECUTING` | Binds `execution_id`; increments `state_version`. |
| `APPROVED_HOLD` | `T7` | `GRANT_EXPIRY_AUDIT_PENDING` | Binds `expiry_intent_id`; increments `state_version`. |
| `APPROVED_HOLD` | `T13` | `REVOCATION_AUDIT_PENDING` | Binds `revocation_id`; increments `state_version`. |
| `REVOCATION_AUDIT_PENDING` | `T13F` | `REVOKED_HOLD` | Preserves `revocation_id`; increments `state_version`. |
| `EXPIRY_AUDIT_PENDING` (`Proposal=EXPIRED`, `ExpiryIntent=AUDIT_CONFIRMED`) | `T11-V1` | `RELEASE_AUDIT_PENDING` | Per `DDB-01A §4.1` (`T11-V1-PROPOSAL-NORMAL-EXPIRY`): requires `Reservation=EXPIRY_AUDIT_PENDING` (`RV`), `Proposal=EXPIRED` (`PV`, `expiry_intent_id`, `bucket_lock_generation`, `context_digest`), `ExpiryIntent=AUDIT_CONFIRMED` (`EV`), and `VERIFIED` `ProposalExpired` receipt; binds `release_id`, `release_audit_id`, `release_payload_digest`, `terminal_receipt_id`, `old_reservation_version`; `RV` → `RV + 1`. |
| `APPROVAL_EXPIRY_AUDIT_PENDING` (`Proposal=EXPIRED`, `Decision=APPROVAL_EXPIRED`, `ExpiryIntent=AUDIT_CONFIRMED`) | `T11-V2` | `RELEASE_AUDIT_PENDING` | Requires `VERIFIED` `ApprovalExpired` receipt; binds `release_id`, `release_audit_id`, `release_payload_digest`, `terminal_receipt_id`, `old_reservation_version`; `RV` → `RV + 1`. |
| `HELD` (`Proposal=REJECTED`, `Decision=REJECTED`) | `T11-V3` | `RELEASE_AUDIT_PENDING` | Requires `VERIFIED` `ProposalRejectionIntentReserved` receipt *(Policy B: no decision-key `TrustControl` recheck)*; binds `release_id`, `release_audit_id`, `release_payload_digest`, `terminal_receipt_id`, `old_reservation_version`; `RV` → `RV + 1`. |
| `GRANT_EXPIRY_AUDIT_PENDING` (`Proposal=APPROVED`, `Decision=APPROVAL_CONFIRMED`, `Grant=EXPIRED`, `ExpiryIntent=AUDIT_CONFIRMED`) | `T11-V4` | `RELEASE_AUDIT_PENDING` | Requires `VERIFIED` `GrantExpired` receipt; binds `release_id`, `release_audit_id`, `release_payload_digest`, `terminal_receipt_id`, `old_reservation_version`; `RV` → `RV + 1`. |
| `REVOKED_HOLD` (`Proposal=APPROVED`, `Decision=APPROVAL_CONFIRMED`, `Grant=REVOKED`, `RevocationIntent=AUDIT_CONFIRMED`) | `T11-V5` | `RELEASE_AUDIT_PENDING` | Requires `VERIFIED` `GrantRevoked` receipt *(`GrantIssued` excluded)*; binds `release_id`, `release_audit_id`, `release_payload_digest`, `terminal_receipt_id`, `old_reservation_version`; `RV` → `RV + 1`. |
| `EXECUTING` (`Proposal=APPROVED`, `Decision=APPROVAL_CONFIRMED`, `Grant=CONSUMED`, `Execution IN {DRY_RUN_COMPLETED, EXECUTION_VERIFIED, EXECUTION_FAILED}`) | `T11-V6` | `RELEASE_AUDIT_PENDING` | Rejects `OUTCOME_UNKNOWN`; requires `VERIFIED` terminal execution receipt; binds `release_id`, `release_audit_id`, `release_payload_digest`, `terminal_receipt_id`, `old_reservation_version`; `RV` → `RV + 1`. |
| `RELEASE_AUDIT_PENDING` | `T12-R` | `RELEASED` | Binds `release_receipt_id`, `release_receipt_digest`, `finalization_id`; increments `state_version`. |
| `RELEASE_AUDIT_PENDING` | `T11Q` | `QUARANTINE_RELEASE_AUDIT_PENDING` | Binds `quarantine_release_id`, `quarantine_release_audit_id`, `quarantine_release_payload_digest`. |
| `QUARANTINE_RELEASE_AUDIT_PENDING` | `T12-RQ` | `RELEASED` | Binds `quarantine_release_receipt_digest`, `quarantine_release_finalization_id`. |
| `RELEASED` | `T8N` / `T8N-Q` | `HELD` (`old_gen + 1`) | Preserves 8 core attributes (`schema_version`, `status`, `proposal_id`, `generation`, `owner_token_hash`, `context_digest`, `deadline`, `state_version`); `T8N` `REMOVE`s 12 prior-generation fields (`old_reservation_version`, `terminal_receipt_id`, `expiry_intent_id`, `grant_id`, `execution_id`, `revocation_id`, plus 6 release fields); `T8N-Q` `REMOVE`s all 17 (those 12 plus 5 quarantine-release fields). |

### 1.6 `schema_version` & Schema Migration Contract (`B2B-4`)
- **Uniform `schema_version`:** All Phase 2+ mutable and immutable DynamoDB items carry `schema_version` (`S`, initial baseline `"iam03b-v1"`).
- **Fail-Closed Rule:** Readers **never** silently accept a missing or unrecognized `schema_version` (or legacy `schema`). Any item without an explicitly recognized version identifier fails closed unless handled by an explicit, bounded `SCHEMA_MIGRATION` transition.
- **Legacy Compatibility:** Existing `AuditReceipt` (`schema = "iam03b-audit-receipt-v1"`) and `ProposalContext` (`schema = "iam03b-proposal-context-v1"`) identifiers remain preserved. New Phase 2+ `AuditReceipt` items carry **both** `schema = "iam03b-audit-receipt-v1"` (for the 26-field `receipt_digest` canonicalization in `IAM-03B`) and top-level `schema_version = "iam03b-v1"`, whereas legacy immutable `AuditReceipt` items carrying `schema = "iam03b-audit-receipt-v1"` without `schema_version` remain permanently readable under explicit legacy allowlisting **without destructive migration**. Pre-`schema_version` Phase 1 mutable items (`Event`, `EventIdempotency`, `Proposal`, `Reservation`, `Decision`, `ExpiryIntent`, `AuditOutbox`) use `source_schema_version = "LEGACY_UNVERSIONED_V0"` in `SCHEMA_MIGRATION` and must be explicitly migrated before Phase 2+ consumption.
- **Exhaustive Entity `schema_version` Coverage Table:**

| Entity (`§1.2`) | Record Class | New-Record Version | Legacy / Compatibility Rule | Immutable? |
|---|---|---|---|---|
| **Event** | Mutable | `schema_version = "iam03b-v1"` | Pre-Phase-2 items with `attribute_not_exists(schema_version)` and valid Phase 1 structure map to `LEGACY_UNVERSIONED_V0` for `SCHEMA_MIGRATION` (fail closed otherwise). | No |
| **EventIdempotency** | Mutable | `schema_version = "iam03b-v1"` | Pre-Phase-2 items with `attribute_not_exists(schema_version)` and valid Phase 1 structure map to `LEGACY_UNVERSIONED_V0` for `SCHEMA_MIGRATION` (fail closed otherwise). | No |
| **Proposal** | Mutable | `schema_version = "iam03b-v1"` | Embedded `ProposalContext` retains `schema = "iam03b-proposal-context-v1"`; pre-Phase-2 items with `attribute_not_exists(schema_version)` and valid Phase 1 structure map to `LEGACY_UNVERSIONED_V0` for `SCHEMA_MIGRATION`. | No |
| **Reservation** | Mutable | `schema_version = "iam03b-v1"` | Pre-Phase-2 items with `attribute_not_exists(schema_version)` and valid Phase 1 structure map to `LEGACY_UNVERSIONED_V0` for `SCHEMA_MIGRATION` (fail closed otherwise). | No |
| **Decision** | Mutable | `schema_version = "iam03b-v1"` | Pre-Phase-2 items with `attribute_not_exists(schema_version)` and valid Phase 1 structure map to `LEGACY_UNVERSIONED_V0` for `SCHEMA_MIGRATION` (fail closed otherwise). | No |
| **ExpiryIntent** | Mutable | `schema_version = "iam03b-v1"` | Pre-Phase-2 items with `attribute_not_exists(schema_version)` and valid Phase 1 structure map to `LEGACY_UNVERSIONED_V0` for `SCHEMA_MIGRATION` (fail closed otherwise). | No |
| **AuditOutbox** | Mutable (`PENDING`→`DELIVERED`) | `schema_version = "iam03b-v1"` | Pre-Phase-2 items with `attribute_not_exists(schema_version)` and valid Phase 1 structure map to `LEGACY_UNVERSIONED_V0` for `SCHEMA_MIGRATION`; archival checks require `schema_version = "iam03b-v1"`. | No |
| **Grant** | Mutable (Phase 2+) | `schema_version = "iam03b-v1"` | Phase 2+ only; missing/unknown `schema_version` fails closed. | No |
| **PolicyVersion** | Immutable (Phase 2+) | `schema_version = "iam03b-v1"` | Immutable policy record; new policy versions create new items rather than mutating in place. | **Yes** |
| **AuditReceipt** | Immutable (Phase 2+) | `schema = "iam03b-audit-receipt-v1"` **and** `schema_version = "iam03b-v1"` | Legacy immutable receipts with `schema = "iam03b-audit-receipt-v1"` and `attribute_not_exists(schema_version)` are permanently allowlisted **without destructive migration**; missing/unknown `schema` or unrecognized `schema_version` fails closed. | **Yes** |
| **TrustControl** | Mutable (Phase 2+) | `schema_version = "iam03b-v1"` | Phase 2+ only; missing/unknown `schema_version` fails closed. | No |
| **RecoveryRequest** | Mutable (Phase 2+) | `schema_version = "iam03b-v1"` | Phase 2+ only; missing/unknown `schema_version` fails closed. | No |
| **RevocationIntent** | Mutable (Phase 2+) | `schema_version = "iam03b-v1"` | Phase 2+ only; missing/unknown `schema_version` fails closed. | No |
| **Execution** | Mutable (Phase 2+) | `schema_version = "iam03b-v1"` | Phase 2+ only; missing/unknown `schema_version` fails closed. | No |
| **EXEC_ID** | Immutable (Phase 2+) | `schema_version = "iam03b-v1"` | Permanent reservation; never mutated or migrated destructively. | **Yes** |
| **TXN_COMMIT** | Immutable (Phase 2+) | `schema_version = "iam03b-v1"` | Permanent commit marker; never mutated. | **Yes** |
| **QuarantineRelease** | Mutable (Phase 2+) | `schema_version = "iam03b-v1"` | Phase 2+ only; missing/unknown `schema_version` fails closed. | No |
| **WITNESS_NONCE** | Immutable (Phase 2+) | `schema_version = "iam03b-v1"` | Permanent consumed nonce; never mutated. | **Yes** |
| **REVOCATION_POLICY** | Immutable (Phase 2+) | `schema_version = "iam03b-v1"` | Immutable policy record; new policy versions create new items. | **Yes** |
| **TRUST_INCIDENT** | Mutable (Phase 2+) | `schema_version = "iam03b-v1"` | Phase 2+ only; missing/unknown `schema_version` fails closed. | No |
| **TRUST_POLICY** | Immutable (Phase 2+) | `schema_version = "iam03b-v1"` | Immutable policy record; new policy versions create new items. | **Yes** |
| **PolicyActivation** | Mutable pointer (Phase 2+) | `schema_version = "iam03b-v1"` | Phase 2+ only; missing/unknown `schema_version` fails closed. | No |
| **Dispatch** | Immutable (Phase 2+) | `schema_version = "iam03b-v1"` | Immutable execution claim; never mutated. | **Yes** |
| **DispatchPermit** | Mutable (Phase 2+) | `schema_version = "iam03b-v1"` | Phase 2+ only; missing/unknown `schema_version` fails closed. | No |
| **AUDIT_RETENTION_POLICY** | Immutable (Phase 2+) | `schema_version = "iam03b-v1"` | Immutable policy record; new policy versions create new items. | **Yes** |
| **SCHEMA_MIGRATION** | Mutable tracking (Phase 2+) | `schema_version = "iam03b-v1"` | Phase 2+ only; missing/unknown `schema_version` fails closed. | No |

- **Migration Security & Recovery (`SCHEMA_MIGRATION#<migration_id>/STATE`):**
  - `migration_id = hex(H("iam03b-schema-migration-v1", source_schema_version, target_schema_version, target_pk, target_sk, migration_payload_digest))`, where `migration_payload_digest = hex(SHA-256(b"iam03b-migration-payload-v1\x00" + jcs_bytes(canonical_migration_payload)))`.
  - **Canonical Migration Payload & DynamoDB `N` Normalization (`F4`):**
    - `canonical_migration_payload` binds `schema = "iam03b-migration-payload-v1"`, `entity_type`, `migration_variant`, `source_schema_version`, `target_schema_version`, `target_pk`, `target_sk`, sorted `absent_guarded_attributes`, typed `source_snapshot`, deterministic `target_state = Transform(source_snapshot, transformation_rules)` (no wall-clock timestamps, random IDs, or external lookups), and `transformation_rules` (`rule_id`, sorted `set_attributes`, sorted `remove_attributes`).
    - All `source_snapshot` and `target_state` values use single-key typed DynamoDB AttributeValue objects (`S`, `N`, `BOOL`, `NULL`, `B` Base64, non-empty unique sorted `SS`/`NS`/`BS`, UTF-16BE-sorted `M`, order-preserved `L`) serialized via RFC 8785 JCS; lone surrogates and unsupported types fail closed. Absent attributes are omitted from `source_snapshot` and listed in `absent_guarded_attributes` (distinct from explicit `{"NULL": true}` and empty values).
    - **DynamoDB `N` canonicalization (zero IEEE-754 `float`):** Reject raw inputs `> 256` chars or exponent digit strings `> 16` chars (`MAX_INPUT_LEN = 256`, `MAX_EXP_DIGITS = 16`); match `^[+-]?([0-9]+(\.[0-9]+)?|\.[0-9]+)([eE][+-]?[0-9]{1,16})?$`; strip leading/trailing zeros (normalizing `"-0"` / `"-0.0"` → `"0"`); enforce `<= 38` significant digits and normalized exponent `-130 <= exp <= 125`; emit fixed-decimal string (max `170` chars, e.g. `"-0." + ("0"*129) + ("9"*38)`; `178` bytes in `{"N": "..."}`).
  - **Legacy-Unversioned vs. Malformed/Unsupported Records:** Pre-`schema_version` Phase 1 mutable records use the explicit `source_schema_version = "LEGACY_UNVERSIONED_V0"` sentinel. Migration requires `attribute_not_exists(schema_version)` **and** positive structural validation against the entity's known Phase 1 schema (required keys, `state_version`, valid status); malformed, corrupted, or unrecognized-version records **fail closed** and are rejected from migration. Immutable entities (including legacy `AuditReceipt`) are never destructively migrated.
  - **Generic 7-Entity Direct One-Shot `COMPLETED` Migration (`F4` — 2-Action `TransactWriteItems`, preserving `F6-04` separate):**
    - All 7 Phase 1 mutable entities (`Event`, `EventIdempotency`, `Proposal`, `Decision`, `ExpiryIntent`, unarchived `AuditOutbox`, and non-`HELD` `Reservation`) use the same 2-action direct one-shot pattern as `F6-04` (Action 1: conditional `Update` with executable `UpdateExpression` `SET #schv = :tgt_schv, #sv = #sv + :one` where `#schv = "schema_version"`, `#sv = "state_version"`, `:tgt_schv = {"S":"iam03b-v1"}`, `:one = {"N":"1"}`, conditioned on `attribute_not_exists(#schv)` or `#schv = :src_schv`, `#sv = :sv_pre`, required equality guards, and per-attribute observed-value/absence guards across all optional schema attributes; Action 2: `Put SCHEMA_MIGRATION#<migration_id>/STATE` with `attribute_not_exists(PK)`, `status = "COMPLETED"`, `state_version = 1`; never `PENDING` or `FAILED`). `ClientRequestToken` binds `variant_id = "SCHEMA_MIGRATION_<ENTITY>"`, `operation_id = migration_id`, `txn_payload_digest`, and `{"<ENTITY_KEY>": <sv_pre>}`.
    - Entity-specific invariants: `Proposal` rejects unknown/corrupt statuses and **never fabricates** Option D `execution_id`/`workflow_execution_arn`; `AuditOutbox` requires `attribute_not_exists(archived_at)` (legacy unversioned items with `archived_at` fail closed); non-`HELD` `Reservation` uses `SET`-only (never `F6-04`'s 17-field `REMOVE`); `F6-04` `HELD` `Reservation` remains separate.
    - **Atomic `TransactGetItems` Recovery (`F4`):** Read `(Target Entity, SCHEMA_MIGRATION#<migration_id>/STATE)` atomically. **`COMMITTED`** requires verifying **all** of: target `schema_version == "iam03b-v1"`, `state_version == sv_pre + 1`, expected attributes (and exact `generation` for `Reservation`), **plus** tracker `migration_id`, `target_pk`, `target_sk`, `migration_payload_digest`, `source_schema_version`, `target_schema_version == "iam03b-v1"`, `status == "COMPLETED"`, and `state_version == 1`. **`RETRYABLE`** requires exact pre-state, `sv_pre`, source schema condition, exact observed snapshot, and absent tracker. Any mismatch, `Reservation.generation > gen`, `PENDING`/`FAILED` tracker, or partial state **fails closed**.
  - **Legacy Pre-F6 `HELD` `Reservation` Cleanup (`F6-04` — Direct One-Shot 2-Action `TransactWriteItems`):**
    - **Direct One-Shot Tracker Lifecycle:** Unlike generic multi-step migrations that transition `SCHEMA_MIGRATION` through `PENDING` → `COMPLETED`/`FAILED`, `F6-04` is a **direct one-shot migration**: Action 1 (`Update` `Reservation`) and Action 2 (`Put` `SCHEMA_MIGRATION#<migration_id>/STATE` with `status = "COMPLETED"`) execute atomically in the same `TransactWriteItems` call. `F6-04` **never** creates `PENDING` or `FAILED` tracker items.
    - **Source Schema Conditions:** `source_schema_version = "LEGACY_UNVERSIONED_V0"` (`attribute_not_exists(schema_version)`) or pre-F6 `schema_version = "iam03b-v1"`.
    - **Action 1 (`Update` `RESERVATION#<canonical_bucket_key>/LOCK`):**
      - *Preconditions (Atomic `ConditionExpression` — prose or pre-read classification alone is not executable protection):*
        - **ConditionExpression (base):** `#st = :held AND #pid = :pid AND #gen = :gen AND #sv = :rv AND #own = :own_h AND #ctx = :ctx_d AND #ddl = :ddl AND <source_schema_predicate> AND <stale_17_predicates>`
        - **Source-schema-specific `<source_schema_predicate>`:** `attribute_not_exists(#schv)` when `source_schema_version = "LEGACY_UNVERSIONED_V0"`; `#schv = :src_schv` (`{"S":"iam03b-v1"}`) when `source_schema_version = "iam03b-v1"` (pre-F6).
        - **All 17 stale-attribute predicates (`<stale_17_predicates>`):** Conjunctive (`AND`-joined) atomic guards over all 17 stale attributes in fixed canonical order (`#old_rv`, `#trid`, `#eid`, `#gid`, `#xid`, `#revid`, `#rid`, `#raid`, `#rpd`, `#rrid`, `#rrd`, `#fid`, `#qrid`, `#qraid`, `#qrpd`, `#qrcptd`, `#qfid`). For each attribute, if observed present during pre-read classification, emit `#<alias> = :obs_<alias>` with its exact typed `AttributeValue` (`N` for `old_reservation_version`, `S` for the remaining 16); if observed absent during classification, emit `attribute_not_exists(#<alias>)`. Before constructing the transaction, the migrator must also verify that no observed stale attribute belongs to the active `HELD` `proposal_id`/`generation`; if active vs. stale ownership cannot be disproved or non-`HELD` state bindings conflict, **fail closed**.
      - *Postconditions (`UpdateExpression`):* `SET #schv = :tgt_schv, #sv = #sv + :one REMOVE #old_rv, #trid, #eid, #gid, #xid, #revid, #rid, #raid, #rpd, #rrid, #rrd, #fid, #qrid, #qraid, #qrpd, #qrcptd, #qfid` (preserving all 8 core `Reservation` attributes).
      - *Deterministic Alias Generation & Complete `ExpressionAttributeNames` (all 25 aliases; all reserved words such as `status` aliased; no duplicates):* `{"#st":"status","#pid":"proposal_id","#gen":"generation","#sv":"state_version","#own":"owner_token_hash","#ctx":"context_digest","#ddl":"deadline","#schv":"schema_version","#old_rv":"old_reservation_version","#trid":"terminal_receipt_id","#eid":"expiry_intent_id","#gid":"grant_id","#xid":"execution_id","#revid":"revocation_id","#rid":"release_id","#raid":"release_audit_id","#rpd":"release_payload_digest","#rrid":"release_receipt_id","#rrd":"release_receipt_digest","#fid":"finalization_id","#qrid":"quarantine_release_id","#qraid":"quarantine_release_audit_id","#qrpd":"quarantine_release_payload_digest","#qrcptd":"quarantine_release_receipt_digest","#qfid":"quarantine_release_finalization_id"}`.
      - *Complete `ExpressionAttributeValues` (strictly matching active placeholders so DynamoDB never rejects unused values):* Always includes `{":held":{"S":"HELD"},":pid":{"S":"<pid>"},":gen":{"N":"<gen>"},":rv":{"N":"<rv>"},":own_h":{"S":"<own_h>"},":ctx_d":{"S":"<ctx_d>"},":ddl":{"N":"<ddl>"},":tgt_schv":{"S":"iam03b-v1"},":one":{"N":"1"}}`; includes `":src_schv":{"S":"iam03b-v1"}` **only** when `source_schema_version = "iam03b-v1"`; and for each of the 17 stale attributes observed present, includes `:obs_<alias>` (`":obs_old_rv":{"N":"<val>"}` for `old_reservation_version`; `":obs_<alias>":{"S":"<val>"}` for each of the 16 `S` fields: `:obs_trid`, `:obs_eid`, `:obs_gid`, `:obs_xid`, `:obs_revid`, `:obs_rid`, `:obs_raid`, `:obs_rpd`, `:obs_rrid`, `:obs_rrd`, `:obs_fid`, `:obs_qrid`, `:obs_qraid`, `:obs_qrpd`, `:obs_qrcptd`, `:obs_qfid`) and omits `:obs_<alias>` whenever `attribute_not_exists(#<alias>)` is emitted.
      - *Illustrative Fully Expanded Example (illustrative only — not a fixed production snapshot; assumes pre-F6 `"iam03b-v1"` where `old_reservation_version` and `terminal_receipt_id` were observed present and the remaining 15 stale attributes were observed absent; for `"LEGACY_UNVERSIONED_V0"`, replace `#schv = :src_schv` with `attribute_not_exists(#schv)` and omit `:src_schv`):*
        - `ConditionExpression`: `#st = :held AND #pid = :pid AND #gen = :gen AND #sv = :rv AND #own = :own_h AND #ctx = :ctx_d AND #ddl = :ddl AND #schv = :src_schv AND #old_rv = :obs_old_rv AND #trid = :obs_trid AND attribute_not_exists(#eid) AND attribute_not_exists(#gid) AND attribute_not_exists(#xid) AND attribute_not_exists(#revid) AND attribute_not_exists(#rid) AND attribute_not_exists(#raid) AND attribute_not_exists(#rpd) AND attribute_not_exists(#rrid) AND attribute_not_exists(#rrd) AND attribute_not_exists(#fid) AND attribute_not_exists(#qrid) AND attribute_not_exists(#qraid) AND attribute_not_exists(#qrpd) AND attribute_not_exists(#qrcptd) AND attribute_not_exists(#qfid)`
        - `ExpressionAttributeNames`: all 25 aliases listed above (`#st` through `#qfid`).
        - `ExpressionAttributeValues`: `{":held":{"S":"HELD"},":pid":{"S":"prop-001"},":gen":{"N":"1"},":rv":{"N":"1"},":own_h":{"S":"<own_h>"},":ctx_d":{"S":"<ctx_d>"},":ddl":{"N":"1766640000"},":src_schv":{"S":"iam03b-v1"},":tgt_schv":{"S":"iam03b-v1"},":one":{"N":"1"},":obs_old_rv":{"N":"1"},":obs_trid":{"S":"audit-exp-000"}}` *(exact placeholders for the active predicates and `UpdateExpression`, with no unused values)*.
    - **Action 2 (`Put` `SCHEMA_MIGRATION#<migration_id>/STATE`):** `attribute_not_exists(PK)`, `schema_version = "iam03b-v1"`, `migration_id`, `status = "COMPLETED"`, `state_version = 1`, `source_schema_version`, `target_schema_version = "iam03b-v1"`, `target_pk = "RESERVATION#<canonical_bucket_key>"`, `target_sk = "LOCK"`, `migration_payload_digest` (atomically coupled in the same `TransactWriteItems` call; `ClientRequestToken` derived from `migration_id`, `txn_payload_digest`, and `{"RESERVATION": RV}` per `§1.2`/`§4.2`).
    - **Concurrency & Lost-Response Recovery:** Conditioned on exact `state_version = :rv`, `generation = :gen`, `proposal_id = :pid`, all 17 stale-attribute predicates, and `attribute_not_exists(PK)` on `SCHEMA_MIGRATION` (serializing against concurrent `T8E` and concurrent migrations). Strongly read (`ConsistentRead=True`) `RESERVATION` and `SCHEMA_MIGRATION#<migration_id>/STATE`: (1) **Committed:** `Reservation` has `schema_version = "iam03b-v1"`, `state_version = RV + 1`, 8 core attributes preserved at exact `generation`/`proposal_id`, all 17 stale attributes removed, and `SCHEMA_MIGRATION` exists with `status = "COMPLETED"`, `state_version = 1`, and matching `target_pk`/`target_sk`/`migration_payload_digest`; (2) **Retryable:** `Reservation` remains at exact pre-state/pre-version/`generation`/`proposal_id`/source-schema and the **exact same 17-attribute observed-value/absence snapshot**, and `SCHEMA_MIGRATION` is absent → retry with identical `migration_id` and `ClientRequestToken`; (3) **Otherwise (Fail-Closed):** any mismatch (including any change in the 17-attribute snapshot), `Reservation.generation > gen`, or unexpected `SCHEMA_MIGRATION` state (including `PENDING` or `FAILED`, which `F6-04` never creates) → **fail closed**; never retry against an advanced `Reservation.generation`.
  - Lost migration responses are resolved by strongly reading the target item and `SCHEMA_MIGRATION#<migration_id>/STATE`.

---

## 2. Durable Idempotency

- **Event Identity:** `scoped_event_key` binds `(account, source, source_event_id)` from the trusted EventBridge envelope. `attempt_id = hex(H("event-attempt-v1", scoped_event_key, original_event_digest))`.
- **Conditional Creation (`T0`):** `PutItem` inside `TransactWriteItems` uses `attribute_not_exists(PK)` on `EVENT_IDEM`, `EVENT`, and `AUDIT#OUTBOX`.
- **Duplicate Event Handling:** On `TransactionCanceledException`, the worker strongly reads all three items:
  - Matching `original_event_digest` across `EventIdempotency` and `Event`, plus verified `AuditOutbox` digest/ID → idempotent duplicate (`claim_event_with_lease` returns `None` unless the same in-memory execution holds the matching `owner_token_hash` and active lease).
  - Conflicting `original_event_digest` under the same `scoped_event_key` → integrity incident; fails closed.
- **Retention & Expiry:** Authoritative `EventIdempotency`, `Proposal`, `Decision`, `ExpiryIntent`, and `AuditReceipt` records carry **no DynamoDB TTL** so historical rejections, expirations, and audit proofs are never silently purged (preserving `reset_event` invariants in [`idempotency.py`](../../lambda/remediation_engine/idempotency.py#L687-L702)).
- **Concurrent Processing:** Concurrent Lambda invocations race on `attribute_not_exists(PK)` (in `T0`) or `state_version` (in `T1`–`T4`); DynamoDB serializes transactions so at most one commits.

---

## 3. Lease Lifecycle

- **Acquisition (`T0`):** Worker generates `owner_token = uuid4().hex` in memory and computes:
  ```python
  owner_token_hash = hashlib.sha256(owner_token.encode("utf-8")).hexdigest()
  ```
  DynamoDB stores **only** `owner_token_hash` (never plaintext `owner_token`), `lease_epoch = 1`, `state_version = 1`, `claimed_at = now`, `lease_expires_at = now + lease_seconds`, and `clock_epsilon = epsilon`.
- **Ownership Verification:** `complete_event_owned`, `fail_event_owned`, and `T1` condition on:
  `#st = :in_progress AND owner_token_hash = :tok_hash AND :now_upper < lease_expires_at AND state_version = :exp_ver`.
- **Fencing Tokens (`lease_epoch` & `generation`):**
  - Event leases fence via monotonic `lease_epoch` + `state_version` on `EVENT#<scoped_event_key>/STATE`.
  - Bucket reservations fence via monotonic `generation` + `state_version` on `RESERVATION#<canonical_bucket_key>/LOCK`.
- **Renewal:** Not implemented in Phase 1 (consistent with [`IAM-03A-implementation-status.md`](IAM-03A-implementation-status.md)); if introduced later, renewal must require active ownership (`:now_upper < lease_expires_at`), matching `owner_token_hash`, and `state_version`, and must never extend an `approval_deadline` or `grant_expires_at`.
- **Expiry & Clock-Skew Model ([IAM-03B v1.7.1 §17.1](IAM-03B-v1.7.1.md#L1224-L1239)):**
  - Trusted runtime clock returns `estimate` and `epsilon` (**provisional target: `1` second** per [ADR-2A5-003](PHASE-2A.5-ARCHITECTURE-OWNER-DECISION-RECORD.md); **not** an established operational guarantee): `now_lower = estimate - epsilon`, `now_upper = estimate + epsilon`. Missing, non-finite, unestablished uncertainty bounds, or unhealthy clock observations fail closed.
  - **Active claim/decision:** requires `now_upper < deadline`.
  - **Approval expiry (`T1E`):** requires `now_lower >= deadline`.
  - **Stale lease recovery (`recover_stale_event`):** requires `now_lower > lease_expires_at`. (`T1` is **initial creation only** with `attribute_not_exists(PK)` on `RESERVATION`; expired `Reservation`s transition through `T1X`/`T1E` → `T12-P` → `T11-V1` → `T12-R-V1` → `T8N-V1`.)
  - **Uncertainty overlap (`now_lower < deadline <= now_upper`):** both claim/decision and expiry/takeover fail closed.
- **Recovery & Stale-Worker Rejection:**
  - `recover_stale_event` updates `EVENT` only when `#st = :in_progress AND :now_lower > lease_expires_at AND attribute_not_exists(proposal_id) AND state_version = :exp_ver`, incrementing `lease_epoch` and `state_version` and installing a new `owner_token_hash`.
  - Any paused old worker attempting `complete_event_owned`, `fail_event_owned`, or `T1` fails `ConditionalCheckFailedException` and raises `PermissionError`.

---

## 4. Transaction Contracts

All transactions execute via DynamoDB `TransactWriteItems` using **RFC 8785 (JCS)** canonicalization (noting that `IdempotencyStore._jcs_canonicalize` in `idempotency.py` must be replaced/verified against RFC 8785 conformance vectors before Phase 2 implementation), length-prefixed domain-separated hashing `H(domain, fields...)`, `txn_payload_digest = hex(SHA-256("iam03b-txn-payload-v1\0" || jcs_bytes(canonical_txn_spec)))`, and deterministic `ClientRequestToken` (first 32 hex chars of `H("iam03b-txn-v1", variant_id, operation_id, txn_payload_digest, canonical_expected_version_map)`). **No two actions in a single transaction may target the same `(PK, SK)`.**

**`canonical_txn_spec` Definition (RFC 8785 JCS):** An ordered JSON array of every action in the `TransactWriteItems` call (in exact transaction order). Each element is a JSON object containing:
- `"op"`: `"Put"`, `"Update"`, or `"ConditionCheck"`.
- `"table"`: Logical/configured target table identifier (`<env>-self-healing-security-state`).
- `"key"`: `{"PK": {"S": "<exact_pk>"}, "SK": {"S": "<exact_sk>"}}`.
- `"condition_expression"`: Exact `ConditionExpression` string.
- `"update_expression"`: Exact `UpdateExpression` string (present for `"Update"`, omitted otherwise).
- `"item"`: Complete typed DynamoDB attribute map (present for `"Put"`, omitted otherwise).
- `"expression_attribute_names"`: Complete `ExpressionAttributeNames` mapping (omitted if none).
- `"expression_attribute_values"`: Complete typed `ExpressionAttributeValues` mapping (`{"S":...}`, `{"N":...}`, `{"BOOL":...}`, etc.; omitted if none).

Pre-commit retries **must** preserve byte-identical `canonical_txn_spec`, `txn_payload_digest`, `canonical_expected_version_map`, and `ClientRequestToken`.

| Txn | Phase | Actions | Distinct Physical `(PK, SK)` Targets | Key Invariants |
|---|---|---:|---|---|
| **T0** | Phase 1 | **3** | `EVENT_IDEM/INTAKE` (`Put`), `EVENT/STATE` (`Put`), `AUDIT/OUTBOX` (`Put`) | Atomic intake + full JCS-canonicalized event audit payload. |
| **T1** | Phase 1 | **6** | `EVENT/STATE` (`Update`), `EVENT_IDEM/INTAKE` (`ConditionCheck`), `PROPOSAL/STATE` (`Put`), `RESERVATION/LOCK` (`Put`), `AUDIT/OUTBOX` (`Put`), `EXEC_ID#<execution_id>/RESERVE` (`Put`) | **Initial creation only** (`attribute_not_exists(PK)` on `Reservation`, `generation = 1`); Option D `workflow_execution_arn` + UUIDv4 `execution_id` + `"ProposalCreated"` outbox + permanent `EXEC_ID` reservation. |
| **T2** | Phase 1 | **5** | `PROPOSAL/STATE` (`Update`), `RESERVATION/LOCK` (`ConditionCheck`), `DECISION/STATE` (`Put`), `AUDIT/OUTBOX` (`Put`), `POLICY/ACTIVE` (`ConditionCheck`) | Does **not** update `Event`; `Proposal` moves `PENDING_APPROVAL` → `APPROVAL_AUDIT_PENDING`; requires `now_upper < approval_deadline`. |
| **T4** | Phase 1 | **4** | `PROPOSAL/STATE` (`Update`), `RESERVATION/LOCK` (`ConditionCheck`), `DECISION/STATE` (`Put`), `AUDIT/OUTBOX` (`Put`) | Rejection intent; does **not** update `Event` or release `Reservation`. |
| **T5** | Phase 2+ | **4** | `PROPOSAL/STATE` (`Update`), `DECISION/STATE` (`Update`), `AUDIT_RECEIPT#<decision_audit_id>/VERIFIED` (`ConditionCheck`), `TRUST#AUDIT_KEY#<skid>#<skv>/CONTROL` (`ConditionCheck`) | Finalizes `REJECTION_AUDIT_PENDING` → `REJECTED` using `T4`'s receipt and `ACTIVE` decision-key check (Policy B); no `T5` outbox; no `Reservation` access. |
| **T8E** | Phase 2+ | **11 / 14** | `Reservation`, `Proposal` (old), `[Decision, Grant, Execution]`, `RecoveryAuthorized` `AuditReceipt`, `AuditKeyTrustControl`, `RecoveryRequest`, `Event`, `EventIdempotency`, `Proposal` (new), `EXEC_ID#<new_xid>/RESERVE`, `2×AuditOutbox` | Authorized early takeover (`generation + 1`); `PENDING_APPROVAL` = 11 actions (Alt 1 + `EXEC_ID`); `APPROVAL_AUDIT_PENDING` / `REJECTION_AUDIT_PENDING` = 14 actions (`+1` `AuditKeyTrustControl`, `+1` `EXEC_ID`). |
| **T8N** | Phase 2+ | **10 / 13** | `Reservation`, `2×AuditReceipt`, `AuditKeyTrustControl`, `Proposal` (old), `[Decision, Grant, Execution]`, `Event`, `EventIdempotency`, `Proposal` (new), `EXEC_ID#<new_xid>/RESERVE`, `AuditOutbox` | Normal reacquisition (`RELEASED` → `HELD`, `old_gen + 1`) across V1–V6; `V1` = 10 actions (Alt 1 + `EXEC_ID`); `V2–V6` = 13 actions (`+1` release `AuditKeyTrustControl`, `+1` `EXEC_ID`). |
| **T1E** | Phase 1 | **5** | `PROPOSAL/STATE` (`Update`), `RESERVATION/LOCK` (`Update`), `GRANT/STATE` (`ConditionCheck` absent), `EXPIRY/STATE` (`Put`), `AUDIT/OUTBOX` (`Put`) | Transitions both `Proposal` and `Reservation` to `EXPIRY_AUDIT_PENDING` (`event_type = "ProposalExpiryIntentReserved"`); requires `now_lower >= deadline`. |
| **T12-P** | Phase 2+ | **4 / 5** | `PROPOSAL/STATE` (`Update`), `EXPIRY/STATE` (`Update`), `AUDIT_RECEIPT#<exp_aid>/VERIFIED` (`ConditionCheck`), `[AUDIT_RECEIPT#<prop_create_aid>/VERIFIED]`, `TRUST#AUDIT_KEY#<exp_skid>#<exp_skv>/CONTROL` (`ConditionCheck`) | Finalizes `PROPOSAL_EXPIRED_AUDIT_PENDING`/`EXPIRY_AUDIT_PENDING` → `EXPIRED`; `T12-P-T1X` = 4 actions (3 without TrustControl); `T12-P-T1E` = 5 actions (4 without TrustControl). |
| **T12-A** | Phase 2+ | **7** | `PROPOSAL/STATE` (`Update`), `DECISION/STATE` (`Update`), `EXPIRY/STATE` (`Update`), `AUDIT_RECEIPT#<app_aid>/VERIFIED` (`ConditionCheck`), `AUDIT_RECEIPT#<exp_aid>/VERIFIED` (`ConditionCheck`), `GRANT#<grant_id>/STATE` (`ConditionCheck` absent), `TRUST#AUDIT_KEY#<exp_skid>#<exp_skv>/CONTROL` (`ConditionCheck`) | Finalizes `APPROVAL_EXPIRED_AUDIT_PENDING` → `EXPIRED` / `APPROVAL_EXPIRED` (7 actions incl. expiry-key `TrustControl`); no `Grant` created; `Reservation` remains `APPROVAL_EXPIRY_AUDIT_PENDING`. |
| **T11Q** | Phase 2+ | **10 / 11 / 12** | `Reservation`, `TrustControl` (`QUARANTINED`), `TrustIncident`, `TrustPolicy`, terminal authority checks, `QuarantineRelease`, `AuditOutbox`, `WITNESS_NONCE` | Emergency quarantine-release intent (`RELEASE_AUDIT_PENDING` → `QUARANTINE_RELEASE_AUDIT_PENDING`, `event_type = "QuarantineReleaseRequested"`); `V1/V3=10`, `V2=11`, `V4–V6=12`. |
| **T12-RQ** | Phase 2+ | **8 / 9 / 10** | `Reservation`, `QuarantineRelease`, emergency `AuditReceipt`, emergency `TrustControl` (`ACTIVE`), terminal authority checks, `WITNESS_NONCE` | Emergency quarantine-release finalization (`QUARANTINE_RELEASE_AUDIT_PENDING` → `RELEASED`); `V1/V3=8`, `V2=9`, `V4–V6=10`. |
| **T8N-Q** | Phase 2+ | **10 / 13** | Same as `T8N`, except A1/A2/A2-Trust bind `qrid`/`qraid`/`qrpd`/`qrcpt_d`, `QuarantineReleaseRequested`, and emergency `TrustControl` | Emergency reacquisition (`RELEASED` → `HELD`, `old_gen + 1`); `V1=10` (Alt 1 + `EXEC_ID`), `V2–V6=13`. Ordinary `T8N-V1..V6` unchanged. |
| **T3 / T3F** | Phase 2+ | **9 / 8** | `Proposal` (`APPROVAL_AUDIT_PENDING` only in `T3`), `Decision`, `Reservation`, `Grant`, `AuditReceipt`, `POLICY_VERSION#<policy_version>/IMMUTABLE`, `AuditOutbox`, `IssuerTrustControl`, `AuditKeyTrustControl` | Deferred to Phase 2; `T3` `version_map`: `AUDIT_KEY_TRUST, DECISION, ISSUER_TRUST, PROPOSAL, RESERVATION`; `T3F` `version_map`: `AUDIT_KEY_TRUST, DECISION, GRANT, ISSUER_TRUST, PROPOSAL, RESERVATION`; `Grant` issuance/activation fails closed in Phase 1. |
| **T6** | Phase 2+ | **11** | `Grant`, `Proposal`, `Reservation`, `Execution`, 2×`AuditReceipt`, `POLICY_VERSION#<policy_version>/IMMUTABLE`, `AuditOutbox` (`ExecutionClaimed`), 2×`TrustControl`, `TXN_COMMIT#<execution_id>/T6` | Deferred to Phase 2; `version_map`: `AUDIT_KEY_TRUST, GRANT, ISSUER_TRUST, PROPOSAL, RESERVATION`; dedicated `T6` Gateway; `consume_approval_grant()` fails closed in Phase 1. |
| **T7 / T12-G** | Phase 2+ | **9 / 8** | Grant-expiry intent and audit-gated finalization | Deferred to Phase 2. |
| **T13 / T13F** | Phase 2+ | **7 / 7** | Clock-independent emergency revocation & independent receipt finalization | Deferred to Phase 2. |
| **TQ / TQF** | Phase 2+ | **4 / 3** | Pre-`T3F` issuer/audit-key quarantine & finalization | Deferred to Phase 2. |

### 4.1 Release and recovery transaction variants (`T11`, `T12-S`, `T12-R`)

The following 16 variants are normative design contracts. `RV` denotes `Reservation.state_version`; `RCV` denotes `RecoveryRequest.recovery_state_version`; `PV`, `DV`, `EV`, `GV`, `RVV`, and `XV` denote `Proposal`, `Decision`, `ExpiryIntent`, `Grant`, `RevocationIntent`, and `Execution` `state_version` values respectively. Every action uses `ExpressionAttributeNames` and typed `ExpressionAttributeValues` (`S`, `N`, `BOOL`). No transaction may target the same `(PK, SK)` more than once.

#### Common deterministic identifiers (`ClientRequestToken` & `AuditOutbox`)
- **`ClientRequestToken` (all 16 variants):** First 32 lowercase hex chars of `H("iam03b-txn-v1", variant_id, operation_id, payload_digest, canonical_expected_version_map)`.
- **`T11-*` IDs:** `release_id = hex(H("reservation-release-v1", resource_key, proposal_id, decimal(generation), owner_token_hash, context_digest, terminal_receipt_id, terminal_payload_digest))`; `release_audit_id = hex(H("iam03b-audit-v1", "ReservationReleaseRequested", release_id, decimal(rv + 1), release_payload_digest))`.
- **`T12-S-*` IDs:** `finalization_id = hex(H("supersession-finalize-v1", recovery_id, variant_id, sorted_receipt_digests, canonical_expected_version_map))`.
- **`T12-R-*` IDs:** `finalization_id = hex(H("release-finalize-v1", release_id, release_audit_id, decimal(rv_pend)))`.

#### Common `T11` expressions (`Update` Reservation + `Put` Release AuditOutbox)
- **Action 1 (`Update` `PK="RESERVATION#<resource_key>"`, `SK="LOCK"`):**
  - `Pre-state / Pre-version:` `#st = :res_pre_st`, `#sv = :rv` → `Post-state / Post-version:` `#st = "RELEASE_AUDIT_PENDING"`, `#sv = :rv + 1`.
  - `ConditionExpression`: `#st = :res_pre_st AND #sv = :rv AND #pid = :pid AND #gen = :gen AND #own = :own_h AND #ctx = :ctx_d` (plus `AND #gid = :gid` for `V4`/`V5`/`V6`, `AND #xid = :xid` for `V6`).
  - `UpdateExpression`: `SET #st = :rel_pend, #sv = #sv + :one, #rid = :rid, #raid = :raid, #rpd = :rpd, #trid = :trid, #old_rv = :rv`
  - `ExpressionAttributeNames`: `{"#st": "status", "#sv": "state_version", "#pid": "proposal_id", "#gen": "generation", "#own": "owner_token_hash", "#ctx": "context_digest", "#rid": "release_id", "#raid": "release_audit_id", "#rpd": "release_payload_digest", "#trid": "terminal_receipt_id", "#old_rv": "old_reservation_version"}` (+ `"#gid": "grant_id"`, `"#xid": "execution_id"` where applicable).
  - `ExpressionAttributeValues`: `{":res_pre_st": {"S": "<pre_state>"}, ":rv": {"N": "<RV>"}, ":one": {"N": "1"}, ":pid": {"S": "<proposal_id>"}, ":gen": {"N": "<generation>"}, ":own_h": {"S": "<owner_token_hash>"}, ":ctx_d": {"S": "<context_digest>"}, ":rel_pend": {"S": "RELEASE_AUDIT_PENDING"}, ":rid": {"S": "<release_id>"}, ":raid": {"S": "<release_audit_id>"}, ":rpd": {"S": "<release_payload_digest>"}, ":trid": {"S": "<terminal_receipt_id>"}}`.
- **Final Action (`Put` `PK="AUDIT#<release_audit_id>"`, `SK="OUTBOX"`):**
  - `ConditionExpression`: `attribute_not_exists(PK)`
  - `Item` (typed): `{"PK": {"S": "AUDIT#<release_audit_id>"}, "SK": {"S": "OUTBOX"}, "audit_id": {"S": "<release_audit_id>"}, "event_type": {"S": "ReservationReleaseRequested"}, "object_id": {"S": "<release_id>"}, "state_version": {"N": "1"}, "payload_digest": {"S": "<release_payload_digest>"}, "canonical_payload": {"S": "<canonical_release_json>"}, "old_reservation_version": {"N": "<RV>"}, "old_proposal_id": {"S": "<proposal_id>"}, "generation": {"N": "<generation>"}, "owner_token_hash": {"S": "<owner_token_hash>"}, "context_digest": {"S": "<context_digest>"}, "terminal_receipt_id": {"S": "<terminal_receipt_id>"}, "terminal_payload_digest": {"S": "<terminal_payload_digest>"}, "delivery_state": {"S": "PENDING"}}`

#### `T11-V1` through `T11-V6` Complete Contracts

1. **`T11-V1-PROPOSAL-NORMAL-EXPIRY` (5 distinct actions):**
   - `operation_id = release_id`; `version_map = {"RESERVATION": RV, "PROPOSAL": PV, "EXPIRY": EV}`.
   - **A1** `Update` `RESERVATION#<resource_key>/LOCK`: `:res_pre_st = {"S": "EXPIRY_AUDIT_PENDING"}` (`RV` → `RV + 1`, `RELEASE_AUDIT_PENDING`).
   - **A2** `ConditionCheck` `PROPOSAL#<pid>/STATE`: `#st = :expd AND #sv = :pv AND #gen = :gen AND #ctx = :ctx_d AND #eid = :eid` (`#st="status", #sv="state_version", #gen="bucket_lock_generation", #ctx="context_digest", #eid="expiry_intent_id"`; `{":expd": {"S": "EXPIRED"}, ":pv": {"N": "<PV>"}, ":gen": {"N": "<gen>"}, ":ctx_d": {"S": "<ctx_d>"}, ":eid": {"S": "<eid>"}}`).
   - **A3** `ConditionCheck` `EXPIRY#<eid>/STATE`: `#st = :ac AND #sv = :ev AND #pid = :pid AND #gen = :gen AND #ctx = :ctx_d` (`{":ac": {"S": "AUDIT_CONFIRMED"}, ":ev": {"N": "<EV>"}, ":pid": {"S": "<pid>"}, ":gen": {"N": "<gen>"}, ":ctx_d": {"S": "<ctx_d>"}}`).
   - **A4** `ConditionCheck` `AUDIT_RECEIPT#<exp_aid>/VERIFIED`: `#st = :ver AND #aid = :exp_aid AND #et = :et AND #pd = :exp_pd AND #srv = :srv AND #pid = :pid AND #gen = :gen AND #ctx = :ctx_d` (`{":ver": {"S": "VERIFIED"}, ":exp_aid": {"S": "<exp_aid>"}, ":et": {"S": "ProposalExpired"}, ":exp_pd": {"S": "<exp_pd>"}, ":srv": {"S": "<srv>"}, ":pid": {"S": "<pid>"}, ":gen": {"N": "<gen>"}, ":ctx_d": {"S": "<ctx_d>"}}`).
   - **A5** `Put` `AUDIT#<release_audit_id>/OUTBOX` (`attribute_not_exists(PK)`).
   - **Uniqueness:** 5 unique `(PK, SK)` pairs: `RESERVATION`, `PROPOSAL`, `EXPIRY`, `AUDIT_RECEIPT#<exp_aid>`, `AUDIT#<release_audit_id>`.

2. **`T11-V2-APPROVAL-EXPIRY` (6 distinct actions):**
   - `operation_id = release_id`; `version_map = {"RESERVATION": RV, "PROPOSAL": PV, "DECISION": DV, "EXPIRY": EV}`.
   - **A1** `Update` `RESERVATION#<resource_key>/LOCK`: `:res_pre_st = {"S": "APPROVAL_EXPIRY_AUDIT_PENDING"}` (`RV` → `RV + 1`, `RELEASE_AUDIT_PENDING`).
   - **A2** `ConditionCheck` `PROPOSAL#<pid>/STATE`: `#st = :expd AND #sv = :pv AND #gen = :gen AND #ctx = :ctx_d AND #eid = :eid` (`:expd = {"S": "EXPIRED"}`).
   - **A3** `ConditionCheck` `DECISION#<did>/STATE`: `#st = :ae AND #sv = :dv AND #pid = :pid AND #gen = :gen AND #ctx = :ctx_d AND #eid = :eid` (`{":ae": {"S": "APPROVAL_EXPIRED"}, ":dv": {"N": "<DV>"}, ...}`).
   - **A4** `ConditionCheck` `EXPIRY#<eid>/STATE`: `#st = :ac AND #sv = :ev AND #pid = :pid AND #did = :did AND #gen = :gen AND #ctx = :ctx_d` (`{":ac": {"S": "AUDIT_CONFIRMED"}, ":ev": {"N": "<EV>"}, ...}`).
   - **A5** `ConditionCheck` `AUDIT_RECEIPT#<exp_aid>/VERIFIED`: `#st = :ver AND #aid = :exp_aid AND #et = :et AND #pd = :exp_pd AND #srv = :srv AND #pid = :pid AND #gen = :gen AND #ctx = :ctx_d` (`:et = {"S": "ApprovalExpired"}`).
   - **A6** `Put` `AUDIT#<release_audit_id>/OUTBOX` (`attribute_not_exists(PK)`).
   - **Uniqueness:** 6 unique `(PK, SK)` pairs: `RESERVATION`, `PROPOSAL`, `DECISION`, `EXPIRY`, `AUDIT_RECEIPT#<exp_aid>`, `AUDIT#<release_audit_id>`.

3. **`T11-V3-REJECTION` (5 distinct actions):**
   - `operation_id = release_id`; `version_map = {"RESERVATION": RV, "PROPOSAL": PV, "DECISION": DV}`.
   - **A1** `Update` `RESERVATION#<resource_key>/LOCK`: `:res_pre_st = {"S": "HELD"}` (`RV` → `RV + 1`, `RELEASE_AUDIT_PENDING`).
   - **A2** `ConditionCheck` `PROPOSAL#<pid>/STATE`: `#st = :rej AND #sv = :pv AND #did = :did AND #gen = :gen AND #ctx = :ctx_d` (`{":rej": {"S": "REJECTED"}, ":pv": {"N": "<PV>"}, ":did": {"S": "<did>"}, ...}`).
   - **A3** `ConditionCheck` `DECISION#<did>/STATE`: `#st = :rej AND #sv = :dv AND #dec = :rdec AND #pid = :pid AND #gen = :gen AND #ctx = :ctx_d` (`{":rej": {"S": "REJECTED"}, ":dv": {"N": "<DV>"}, ":rdec": {"S": "REJECT"}, ...}`).
   - **A4** `ConditionCheck` `AUDIT_RECEIPT#<decision_audit_id>/VERIFIED`: `#st = :ver AND #aid = :dec_aid AND #et = :et AND #pd = :rej_pd AND #srv = :srv AND #pid = :pid AND #gen = :gen AND #ctx = :ctx_d` (`:et = {"S": "ProposalRejectionIntentReserved"}`, where `decision_audit_id` is the `T4` rejection-intent audit ID). Does **not** recheck decision signing-key trust after `T5` has finalized `REJECTED` (Policy B).
   - **A5** `Put` `AUDIT#<release_audit_id>/OUTBOX` (`attribute_not_exists(PK)`).
   - **Uniqueness:** 5 unique `(PK, SK)` pairs: `RESERVATION`, `PROPOSAL`, `DECISION`, `AUDIT_RECEIPT#<decision_audit_id>`, `AUDIT#<release_audit_id>`.

4. **`T11-V4-GRANT-EXPIRY` (7 distinct actions):**
   - `operation_id = release_id`; `version_map = {"RESERVATION": RV, "PROPOSAL": PV, "DECISION": DV, "GRANT": GV, "EXPIRY": EV}`.
   - **A1** `Update` `RESERVATION#<resource_key>/LOCK`: `:res_pre_st = {"S": "GRANT_EXPIRY_AUDIT_PENDING"}` (`RV` → `RV + 1`, `RELEASE_AUDIT_PENDING`).
   - **A2** `ConditionCheck` `PROPOSAL#<pid>/STATE`: `#st = :app AND #sv = :pv AND #did = :did AND #gen = :gen AND #ctx = :ctx_d` (`:app = {"S": "APPROVED"}`).
   - **A3** `ConditionCheck` `DECISION#<did>/STATE`: `#st = :ac AND #sv = :dv AND #pid = :pid AND #gen = :gen AND #ctx = :ctx_d` (`:ac = {"S": "APPROVAL_CONFIRMED"}`).
   - **A4** `ConditionCheck` `GRANT#<gid>/STATE`: `#st = :expd AND #sv = :gv AND #pid = :pid AND #did = :did AND #gen = :gen AND #ctx = :ctx_d` (`:expd = {"S": "EXPIRED"}`).
   - **A5** `ConditionCheck` `EXPIRY#<eid>/STATE`: `#st = :audc AND #sv = :ev AND #gid = :gid AND #pid = :pid AND #gen = :gen AND #ctx = :ctx_d` (`:audc = {"S": "AUDIT_CONFIRMED"}`).
   - **A6** `ConditionCheck` `AUDIT_RECEIPT#<gexp_aid>/VERIFIED`: `#st = :ver AND #aid = :gexp_aid AND #et = :et AND #pd = :gexp_pd AND #srv = :srv AND #pid = :pid AND #gen = :gen AND #ctx = :ctx_d` (`:et = {"S": "GrantExpired"}`).
   - **A7** `Put` `AUDIT#<release_audit_id>/OUTBOX` (`attribute_not_exists(PK)`).
   - **Uniqueness:** 7 unique `(PK, SK)` pairs: `RESERVATION`, `PROPOSAL`, `DECISION`, `GRANT`, `EXPIRY`, `AUDIT_RECEIPT#<gexp_aid>`, `AUDIT#<release_audit_id>`.

5. **`T11-V5-GRANT-REVOCATION` (7 distinct actions; `GrantIssued` receipt excluded):**
   - `operation_id = release_id`; `version_map = {"RESERVATION": RV, "PROPOSAL": PV, "DECISION": DV, "GRANT": GV, "REVOCATION": RVV}`.
   - **A1** `Update` `RESERVATION#<resource_key>/LOCK`: `:res_pre_st = {"S": "REVOKED_HOLD"}` (`RV` → `RV + 1`, `RELEASE_AUDIT_PENDING`).
   - **A2** `ConditionCheck` `PROPOSAL#<pid>/STATE`: `#st = :app AND #sv = :pv AND #did = :did AND #gen = :gen AND #ctx = :ctx_d` (`:app = {"S": "APPROVED"}`).
   - **A3** `ConditionCheck` `DECISION#<did>/STATE`: `#st = :ac AND #sv = :dv AND #pid = :pid AND #gen = :gen AND #ctx = :ctx_d` (`:ac = {"S": "APPROVAL_CONFIRMED"}`).
   - **A4** `ConditionCheck` `GRANT#<gid>/STATE`: `#st = :rev AND #sv = :gv AND #pid = :pid AND #did = :did AND #gen = :gen AND #ctx = :ctx_d AND #revid = :rev_id` (`:rev = {"S": "REVOKED"}`).
   - **A5** `ConditionCheck` `REVOCATION#<rev_id>/STATE`: `#st = :audc AND #sv = :rvv AND #gid = :gid AND #pid = :pid AND #gen = :gen AND #ctx = :ctx_d` (`:audc = {"S": "AUDIT_CONFIRMED"}`).
   - **A6** `ConditionCheck` `AUDIT_RECEIPT#<rev_aid>/VERIFIED`: `#st = :ver AND #aid = :rev_aid AND #et = :et AND #pd = :rev_pd AND #srv = :srv AND #pid = :pid AND #gen = :gen AND #ctx = :ctx_d` (`:et = {"S": "GrantRevoked"}`). *(Historical `GrantIssued` receipt is intentionally not checked.)*
   - **A7** `Put` `AUDIT#<release_audit_id>/OUTBOX` (`attribute_not_exists(PK)`).
   - **Uniqueness:** 7 unique `(PK, SK)` pairs: `RESERVATION`, `PROPOSAL`, `DECISION`, `GRANT`, `REVOCATION`, `AUDIT_RECEIPT#<rev_aid>`, `AUDIT#<release_audit_id>`.

6. **`T11-V6-EXECUTION` (7 distinct actions):**
   - `operation_id = release_id`; `version_map = {"RESERVATION": RV, "PROPOSAL": PV, "DECISION": DV, "GRANT": GV, "EXECUTION": XV}`.
   - **A1** `Update` `RESERVATION#<resource_key>/LOCK`: `:res_pre_st = {"S": "EXECUTING"}` (`RV` → `RV + 1`, `RELEASE_AUDIT_PENDING`).
   - **A2** `ConditionCheck` `PROPOSAL#<pid>/STATE`: `#st = :app AND #sv = :pv AND #did = :did AND #gen = :gen AND #ctx = :ctx_d` (`:app = {"S": "APPROVED"}`).
   - **A3** `ConditionCheck` `DECISION#<did>/STATE`: `#st = :ac AND #sv = :dv AND #pid = :pid AND #gen = :gen AND #ctx = :ctx_d` (`:ac = {"S": "APPROVAL_CONFIRMED"}`).
   - **A4** `ConditionCheck` `GRANT#<gid>/STATE`: `#st = :cons AND #sv = :gv AND #gc = :true AND #xid = :xid AND #pid = :pid AND #gen = :gen AND #ctx = :ctx_d` (`{":cons": {"S": "CONSUMED"}, ":true": {"BOOL": true}, ...}`).
   - **A5** `ConditionCheck` `EXECUTION#<xid>/STATE`: `#st IN (:dry_done, :exec_ver, :exec_fail) AND #sv = :xv AND #gid = :gid AND #pid = :pid AND #gen = :gen AND #ctx = :ctx_d` (`{":dry_done": {"S": "DRY_RUN_COMPLETED"}, ":exec_ver": {"S": "EXECUTION_VERIFIED"}, ":exec_fail": {"S": "EXECUTION_FAILED"}, ":xv": {"N": "<XV>"}, ...}`). *(`OUTCOME_UNKNOWN` and nonterminal states rejected.)*
   - **A6** `ConditionCheck` `AUDIT_RECEIPT#<exec_aid>/VERIFIED`: `#st = :ver AND #aid = :exec_aid AND #et = :et AND #pd = :exec_pd AND #srv = :srv AND #pid = :pid AND #gen = :gen AND #ctx = :ctx_d` (`:et` is terminal execution/verification/dry-run event type).
   - **A7** `Put` `AUDIT#<release_audit_id>/OUTBOX` (`attribute_not_exists(PK)`).
   - **Uniqueness:** 7 unique `(PK, SK)` pairs: `RESERVATION`, `PROPOSAL`, `DECISION`, `GRANT`, `EXECUTION`, `AUDIT_RECEIPT#<exec_aid>`, `AUDIT#<release_audit_id>`.

#### `T12-S-V1` through `T12-S-V4` Complete Contracts (`RCV` = Recovery `state_version`; `RV` = bound old Reservation `state_version`; no `RESERVATION` access)

- **Shared `T12-S` Actions:**
  - **Recovery Update (`Update` `PK="RECOVERY#<recovery_id>"`, `SK="STATE"`):**
    - `Pre/Post:` `RECOVERY_AUDIT_PENDING` (`#rcv = :rcv`) → `AUDIT_CONFIRMED` (`#rcv = :rcv + 1`).
    - `ConditionExpression`: `#st = :rec_pend AND #rcv = :rcv AND #recid = :rec_id AND #opid = :old_pid AND #npid = :new_pid AND #rv = :rv AND #ogen = :old_gen AND #ngen = :new_gen AND #rpd = :rec_pd`
    - `UpdateExpression`: `SET #st = :aud_conf, #rcv = #rcv + :one, #fid = :fid, #rarid = :rarid, #trid = :trid`
    - `ExpressionAttributeNames`: `{"#st": "status", "#rcv": "recovery_state_version", "#recid": "recovery_id", "#opid": "old_proposal_id", "#npid": "new_proposal_id", "#rv": "old_reservation_version", "#ogen": "old_generation", "#ngen": "new_generation", "#rpd": "recovery_payload_digest", "#fid": "finalization_id", "#rarid": "recovery_auth_receipt_id", "#trid": "takeover_receipt_id"}`
    - `ExpressionAttributeValues`: `{":rec_pend": {"S": "RECOVERY_AUDIT_PENDING"}, ":rcv": {"N": "<RCV>"}, ":one": {"N": "1"}, ":rec_id": {"S": "<recovery_id>"}, ":old_pid": {"S": "<old_pid>"}, ":new_pid": {"S": "<new_pid>"}, ":rv": {"N": "<RV>"}, ":old_gen": {"N": "<old_gen>"}, ":new_gen": {"N": "<new_gen>"}, ":rec_pd": {"S": "<rec_pd>"}, ":aud_conf": {"S": "AUDIT_CONFIRMED"}, ":fid": {"S": "<finalization_id>"}, ":rarid": {"S": "<recovery_auth_aid>"}, ":trid": {"S": "<takeover_aid>"}}`.
  - **Recovery Auth Receipt (`ConditionCheck` `PK="AUDIT_RECEIPT#<recovery_auth_aid>"`, `SK="VERIFIED"`):** `#st = :ver AND #aid = :rarid AND #et = :ra_et AND #pd = :ra_pd AND #srv = :srv_ra AND #recid = :rec_id AND #ogen = :old_gen AND #ngen = :new_gen` (`:ra_et = {"S": "RecoveryAuthorized"}`).
  - **Takeover Receipt (`ConditionCheck` `PK="AUDIT_RECEIPT#<takeover_aid>"`, `SK="VERIFIED"`):** `#st = :ver AND #aid = :trid AND #et = :tc_et AND #pd = :tc_pd AND #srv = :srv_tc AND #recid = :rec_id AND #ogen = :old_gen AND #ngen = :new_gen` (`:tc_et = {"S": "ReservationTakeoverCompleted"}`).

1. **`T12-S-V1-PENDING-APPROVAL` (4 distinct actions):**
   - `operation_id = finalization_id`; `version_map = {"RECOVERY": RCV, "PROPOSAL": PV}`.
   - **A1** `Update` `RECOVERY#<recovery_id>/STATE` (`RCV` → `RCV + 1`).
   - **A2** `Update` `PROPOSAL#<old_pid>/STATE`: Cond `#st = :sp AND #sv = :pv AND #gen = :old_gen AND #ctx = :ctx_d AND #recid = :rec_id`; Upd `SET #st = :sup, #sv = #sv + :one, #fid = :fid` (`SUPERSEDED_AUDIT_PENDING` `PV` → `SUPERSEDED` `PV + 1`).
   - **A3–A4** `ConditionCheck` `AUDIT_RECEIPT#<recovery_auth_aid>/VERIFIED` and `AUDIT_RECEIPT#<takeover_aid>/VERIFIED`.
   - **Uniqueness:** 4 unique `(PK, SK)` pairs.

2. **`T12-S-V2-APPROVAL-AUDIT-PENDING` (6 distinct actions):**
   - `operation_id = finalization_id`; `version_map = {"RECOVERY": RCV, "PROPOSAL": PV, "DECISION": DV}`.
   - **A1–A2** Same as `T12-S-V1` A1–A2.
   - **A3** `Update` `DECISION#<did>/STATE`: Cond `#st = :ap AND #sv = :dv AND #pid = :old_pid AND #gen = :old_gen AND #ctx = :ctx_d`; Upd `SET #st = :csup, #sv = #sv + :one, #recid = :rec_id, #fid = :fid` (`APPROVAL_AUDIT_PENDING` `DV` → `CANCELLED_SUPERSEDED_AUDIT_CONFIRMED` `DV + 1`).
   - **A4** `ConditionCheck` `AUDIT_RECEIPT#<app_aid>/VERIFIED`: `#st = :ver AND #aid = :app_aid AND #et = :app_et AND #pd = :app_pd AND #srv = :srv_app AND #pid = :old_pid AND #gen = :old_gen AND #ctx = :ctx_d` (`:app_et = {"S": "ApprovalIntentReserved"}`).
   - **A5–A6** `ConditionCheck` Recovery Auth and Takeover receipts.
   - **Uniqueness:** 6 unique `(PK, SK)` pairs.

3. **`T12-S-V3-REJECTION-PENDING` (6 distinct actions):**
   - `operation_id = finalization_id`; `version_map = {"RECOVERY": RCV, "PROPOSAL": PV, "DECISION": DV}`.
   - **A1** `Update` `RECOVERY#<recovery_id>/STATE` (`RCV` → `RCV + 1`).
   - **A2** `ConditionCheck` `PROPOSAL#<old_pid>/STATE`: `#st = :rp AND #sv = :pv AND #did = :did AND #gen = :old_gen AND #ctx = :ctx_d` (`:rp = {"S": "REJECTION_AUDIT_PENDING"}`).
   - **A3** `ConditionCheck` `DECISION#<did>/STATE`: `#st = :rp AND #sv = :dv AND #dec = :rdec AND #pid = :old_pid AND #gen = :old_gen AND #ctx = :ctx_d` (`:rdec = {"S": "REJECT"}`).
   - **A4** `ConditionCheck` `AUDIT_RECEIPT#<decision_audit_id>/VERIFIED`: `#st = :ver AND #aid = :dec_aid AND #et = :rej_et AND #pd = :rej_pd AND #srv = :srv_rej AND #pid = :old_pid AND #gen = :old_gen AND #ctx = :ctx_d` (`:rej_et = {"S": "ProposalRejectionIntentReserved"}`).
   - **A5–A6** `ConditionCheck` Recovery Auth and Takeover receipts.
   - **Uniqueness:** 6 unique `(PK, SK)` pairs.

4. **`T12-S-V4-REJECTION-FINALIZED` (6 distinct actions):**
   - Identical to `T12-S-V3` except **A2** and **A3** check `#st = :rej` (`{"S": "REJECTED"}`, preserving `T5` finalization). **Uniqueness:** 6 unique `(PK, SK)` pairs.

#### `T12-R-V1` through `T12-R-V6` Complete Contracts (`RELEASE_AUDIT_PENDING` → `RELEASED`)

- **Shared Action 1 (`Update` `PK="RESERVATION#<resource_key>"`, `SK="LOCK"`):**
  - `Pre/Post:` `RELEASE_AUDIT_PENDING` (`#sv = :rv_pend`) → `RELEASED` (`#sv = :rv_pend + 1`; `generation` unchanged).
  - `ConditionExpression`: `#st = :rel_pend AND #sv = :rv_pend AND #rid = :rid AND #raid = :raid AND #rpd = :rpd AND #pid = :pid AND #gen = :gen AND #own = :own_h AND #ctx = :ctx_d`
  - `UpdateExpression`: `SET #st = :released, #sv = #sv + :one, #rrid = :rrid, #rrd = :rrd, #fid = :fid`
  - `ExpressionAttributeNames`: `{"#st": "status", "#sv": "state_version", "#rid": "release_id", "#raid": "release_audit_id", "#rpd": "release_payload_digest", "#pid": "proposal_id", "#gen": "generation", "#own": "owner_token_hash", "#ctx": "context_digest", "#rrid": "release_receipt_id", "#rrd": "release_receipt_digest", "#fid": "finalization_id"}`
  - `ExpressionAttributeValues`: `{":rel_pend": {"S": "RELEASE_AUDIT_PENDING"}, ":rv_pend": {"N": "<RV_pend>"}, ":one": {"N": "1"}, ":rid": {"S": "<release_id>"}, ":raid": {"S": "<release_audit_id>"}, ":rpd": {"S": "<release_payload_digest>"}, ":pid": {"S": "<proposal_id>"}, ":gen": {"N": "<generation>"}, ":own_h": {"S": "<owner_token_hash>"}, ":ctx_d": {"S": "<context_digest>"}, ":released": {"S": "RELEASED"}, ":rrid": {"S": "<release_audit_id>"}, ":rrd": {"S": "<release_payload_digest>"}, ":fid": {"S": "<finalization_id>"}}`.
- **Shared Action 2 (`ConditionCheck` `PK="AUDIT_RECEIPT#<release_audit_id>"`, `SK="VERIFIED"`):**
  - `ConditionExpression`: `#st = :ver AND #aid = :raid AND #et = :rel_et AND #pd = :rpd AND #oid = :rid AND #srv = :srv_rel AND #pid = :pid AND #gen = :gen AND #ctx = :ctx_d` (`#oid = "object_id"`, `:rel_et = {"S": "ReservationReleaseRequested"}`).
- **Remaining `ConditionCheck` Actions & Uniqueness:**
  - `T12-R-V1` (5 actions): A1 + A2 + `T11-V1` A2–A4 (`PROPOSAL`, `EXPIRY`, `AUDIT_RECEIPT#<exp_aid>`). 5 unique `(PK, SK)` pairs.
  - `T12-R-V2` (6 actions): A1 + A2 + `T11-V2` A2–A5 (`PROPOSAL`, `DECISION`, `EXPIRY`, `AUDIT_RECEIPT#<exp_aid>`). 6 unique `(PK, SK)` pairs.
  - `T12-R-V3` (6 actions, Policy B): A1 + A2 + `T11-V3` A2–A4 (`PROPOSAL` with `#rrid`/`#rrd`, `DECISION` with `#rrid`/`#rrd`, `AUDIT_RECEIPT#<decision_audit_id>` with `#rcptd`) + A6 (`ConditionCheck TRUST#AUDIT_KEY#<rel_skid>#<rel_skv>/CONTROL`, `#st = :active AND #sv = :tkv_rel`). If A6 fails because the release key is quarantined while `Reservation` is `RELEASE_AUDIT_PENDING`, `Reservation` remains `RELEASE_AUDIT_PENDING` at unchanged `RV_pend` (interim fail-closed permanent hold; B7 recovery/abort remains OPEN). 6 unique `(PK, SK)` pairs.
  - `T12-R-V4` (7 actions): A1 + A2 + `T11-V4` A2–A6 (`PROPOSAL`, `DECISION`, `GRANT`, `EXPIRY`, `AUDIT_RECEIPT#<gexp_aid>`). 7 unique `(PK, SK)` pairs.
  - `T12-R-V5` (7 actions): A1 + A2 + `T11-V5` A2–A6 (`PROPOSAL`, `DECISION`, `GRANT`, `REVOCATION`, `AUDIT_RECEIPT#<rev_aid>`). *(Excludes `GrantIssued` receipt per IAM-03B §§8/15.11/16.7.)* 7 unique `(PK, SK)` pairs.
  - `T12-R-V6` (7 actions): A1 + A2 + `T11-V6` A2–A6 (`PROPOSAL`, `DECISION`, `GRANT`, `EXECUTION`, `AUDIT_RECEIPT#<exec_aid>`). 7 unique `(PK, SK)` pairs.

The duplicate-key invariant for all 16 variants is:
```text
len(physical_actions) == len(set((PK, SK) for physical_actions))
```

---

### 4.2 T5 — Rejection Finalization Contract (4 Actions — Policy B)

Per [IAM-03B v1.7.1 §8 `T5` (L429–L436)](IAM-03B-v1.7.1.md#L429-L436), [`T12-S` (L594)](IAM-03B-v1.7.1.md#L594), and approved Policy B ([IAM-03B v1.7.2](IAM-03B-v1.7.2-change-proposal.md)), `T5` finalizes an accepted `T4` rejection from `REJECTION_AUDIT_PENDING` (`PV_pre`, `DV_pre`) to terminal `REJECTED` (`PV_rej = PV_pre + 1`, `DV_rej = DV_pre + 1`) on `Proposal` and `Decision`, while atomically verifying `AuditKeyTrustControl` is `ACTIVE`. `T5` uses the authoritative `T4` rejection-intent `AuditReceipt` (`decision_audit_id`), creates **no** separate `T5` `AuditOutbox`, and **never** reads, updates, or releases `RESERVATION#<resource_key>/LOCK`.

#### Deterministic Identifiers, Canonicalization & `ClientRequestToken`
- **`decision_audit_id`:** `hex(H("iam03b-audit-v1", "ProposalRejectionIntentReserved", decision_id, "1", rejection_payload_digest))` (target object: `decision_id`; initial `Decision.state_version`: `"1"`).
- **`finalization_id`:** `hex(H("rejection-finalize-v1", proposal_id, decision_id, decision_audit_id, decimal(pv_pre), decimal(dv_pre)))`.
- **Distinct Digest Definitions:**
  - `rejection_payload_digest` (`payload_digest` on `AuditOutbox`/`AuditReceipt`): `sha256(canonical_t4_outbox_bytes).hexdigest()` — digest of the immutable canonical `T4` rejection `AuditOutbox` payload.
  - `txn_payload_digest`: canonical `T5` `TransactWriteItems` request payload digest used in `ClientRequestToken` derivation (distinct from `T4` `AuditReceipt.payload_digest` `rejection_payload_digest`).
  - `manifest_digest`: `sha256(canonical_sink_manifest_bytes).hexdigest()` — digest of the WORM sink/verifier manifest binding event bytes, sink object/version, and signature.
  - `rejection_receipt_digest` (`receipt_digest` on `AuditReceipt`, persisted on `Proposal`/`Decision` as `rejection_receipt_digest`): `sha256(canonical_audit_receipt_bytes).hexdigest()` — digest of the immutable `AuditReceipt` verification envelope (`schema`, `audit_id`, `authenticated_subject_ref`, `context_digest`, `decision_id`, `event_type`, `generation`, `manifest_digest`, `object_id`, `payload_digest`, `proposal_id`, `signature_algorithm`, `signature_digest`, `signing_key_id`, `signing_key_version`, `sink_acceptance_time`, `sink_account`, `sink_id`, `sink_object_key`, `sink_record_version`, `sink_region`, `status`, `verification_profile`, `verification_result`, `verifier_id`, `verifier_version`). Only `receipt_digest` itself is excluded from the input map.
- **Canonicalization, Types & Optional/Null Handling (`receipt_digest` & `ClientRequestToken`):**
  - `receipt_digest` and `canonical_expected_version_map` are serialized using `IdempotencyStore._jcs_canonicalize` (keys sorted by UTF-16BE code units—equivalent to ASCII lexicographical order for these field names—`separators=(",", ":")`, canonical base-10 integer for `generation` (`N`) / version numbers, UTF-8 encoded). Optional/path-specific fields (e.g., `decision_id`, `authenticated_subject_ref` on non-decision events) are explicitly encoded as JSON `null` when absent so field sets remain fixed; all 26 `receipt_digest` fields are always present in the serialized map. *(Follows existing `IdempotencyStore` implementation with selected RFC 8785 Appendix B vector coverage; full RFC 8785 compliance is not claimed.)*
  - `H(domain, fields...)` hashes `domain_ascii || 0x00 || (uint64_be(len(field_bytes)) || field_bytes)*`.
- **`ClientRequestToken`:** First 32 lowercase hex characters (16 bytes) of `H("iam03b-txn-v1", "T5", finalization_id, txn_payload_digest, canonical_expected_version_map)`.
- **Deterministic Test Vectors (verified):**
  - **Vector A (`finalization_id` & `ClientRequestToken`, 4-action Policy B):** Inputs `proposal_id = "prop-001"`, `decision_id = "dec-001"`, `decision_audit_id = "audit-dec-001"`, `PV_pre = 2`, `DV_pre = 1`, `TKV_DEC = 1`, `txn_payload_digest = "a" * 64` → `canonical_expected_version_map = {"AUDIT_KEY_TRUST":1,"DECISION":1,"PROPOSAL":2}`, `finalization_id = febf0126e7b6b283cf6631d334189bd2d3556a0959665d829d0b49f1c3fd7eeb`, `H("iam03b-txn-v1", ...) = 3a34e9a4f7fd2348c5c5d30e0b396eee8b573c73d021a9fa85512e3ada2d41f4`, `ClientRequestToken = 3a34e9a4f7fd2348c5c5d30e0b396eee`. *(Separate from `IAM-03B v1.7.2` §2.4 Vector 1 fixture `prop-2026-0001`/`dec-2026-0001`, which yields `ClientRequestToken = c58774ee57b9ca7827003e5ac9acb2e7`.)*
  - **Vector B (`receipt_digest`):** Inputs `schema = "iam03b-audit-receipt-v1"`, `audit_id = "audit-dec-001"`, `event_type = "ProposalRejectionIntentReserved"`, `object_id = "dec-001"`, `decision_id = "dec-001"`, `proposal_id = "prop-001"`, `generation = 1`, `context_digest = "b" * 64`, `authenticated_subject_ref = "arn:aws:sts::111122223333:assumed-role/approver/alice"`, `payload_digest = "a" * 64`, `manifest_digest = "c" * 64`, `signature_digest = "d" * 64`, `signing_key_id = "arn:aws:kms:us-east-1:444455556666:key/1234"`, `signing_key_version = "v1"`, `signature_algorithm = "ECDSA_SHA_256"`, `verification_profile = "SIGNED_MANIFEST_V1"`, `verifier_id = "receipt-verifier-01"`, `verifier_version = "1.0.0"`, `verification_result = "VERIFIED"`, `sink_account = "444455556666"`, `sink_region = "us-east-1"`, `sink_id = "audit-worm-bucket"`, `sink_object_key = "events/audit-dec-001.json"`, `sink_record_version = "ver-0001"`, `sink_acceptance_time = "2026-12-25T05:00:00Z"`, `status = "VERIFIED"` → `receipt_digest = b697d9150f01bcc7ab75046af6ed5fc441357cda6c3af4a8fd91c612864fad51`.

#### Action-by-Action `TransactWriteItems` Contract (4 Distinct Physical Keys)

1. **Action 1 — `Update` `PK="PROPOSAL#<proposal_id>"`, `SK="STATE"`:**
   - **Pre-state / Pre-version:** `#st = "REJECTION_AUDIT_PENDING"`, `#sv = :pv_pre` (`N`).
   - **Post-state / Post-version:** `#st = "REJECTED"`, `#sv = :pv_pre + 1` (`PV_rej`, `N`), `finalization_id`, `rejection_receipt_id`, `rejection_receipt_digest`.
   - **`ConditionExpression`:** `#st = :rej_pend AND #sv = :pv_pre AND #pid = :pid AND #intent_id = :did AND #blk_gen = :gen AND #ctx = :ctx_d AND #ddl = :ddl`
   - **`UpdateExpression`:** `SET #st = :rej, #sv = #sv + :one, #fid = :fid, #rrid = :dec_aid, #rrd = :rej_rcpt_d`
   - **`ExpressionAttributeNames`:** `{"#st": "status", "#sv": "state_version", "#pid": "proposal_id", "#intent_id": "decision_intent_id", "#blk_gen": "bucket_lock_generation", "#ctx": "context_digest", "#ddl": "decision_deadline", "#fid": "finalization_id", "#rrid": "rejection_receipt_id", "#rrd": "rejection_receipt_digest"}`
   - **`ExpressionAttributeValues`:** `{":rej_pend": {"S": "REJECTION_AUDIT_PENDING"}, ":pv_pre": {"N": "<PV_pre>"}, ":one": {"N": "1"}, ":pid": {"S": "<proposal_id>"}, ":did": {"S": "<decision_id>"}, ":gen": {"N": "<generation>"}, ":ctx_d": {"S": "<context_digest>"}, ":ddl": {"N": "<decision_deadline>"}, ":rej": {"S": "REJECTED"}, ":fid": {"S": "<finalization_id>"}, ":dec_aid": {"S": "<decision_audit_id>"}, ":rej_rcpt_d": {"S": "<rejection_receipt_digest>"}}`

2. **Action 2 — `Update` `PK="DECISION#<decision_id>"`, `SK="STATE"`:**
   - **Pre-state / Pre-version:** `#st = "REJECTION_AUDIT_PENDING"`, `#sv = :dv_pre` (`N`), `decision = "REJECT"`.
   - **Post-state / Post-version:** `#st = "REJECTED"`, `#sv = :dv_pre + 1` (`DV_rej`, `N`), `finalization_id`, `rejection_receipt_id`, `rejection_receipt_digest`.
   - **`ConditionExpression`:** `#st = :rej_pend AND #sv = :dv_pre AND #dec = :rdec AND #did = :did AND #pid = :pid AND #gen = :gen AND #ctx = :ctx_d AND #sub = :sub`
   - **`UpdateExpression`:** `SET #st = :rej, #sv = #sv + :one, #fid = :fid, #rrid = :dec_aid, #rrd = :rej_rcpt_d`
   - **`ExpressionAttributeNames`:** `{"#st": "status", "#sv": "state_version", "#dec": "decision", "#did": "decision_id", "#pid": "proposal_id", "#gen": "generation", "#ctx": "context_digest", "#sub": "authenticated_subject_ref", "#fid": "finalization_id", "#rrid": "rejection_receipt_id", "#rrd": "rejection_receipt_digest"}`
   - **`ExpressionAttributeValues`:** `{":rej_pend": {"S": "REJECTION_AUDIT_PENDING"}, ":dv_pre": {"N": "<DV_pre>"}, ":one": {"N": "1"}, ":rdec": {"S": "REJECT"}, ":did": {"S": "<decision_id>"}, ":pid": {"S": "<proposal_id>"}, ":gen": {"N": "<generation>"}, ":ctx_d": {"S": "<context_digest>"}, ":sub": {"S": "<authenticated_subject_ref>"}, ":rej": {"S": "REJECTED"}, ":fid": {"S": "<finalization_id>"}, ":dec_aid": {"S": "<decision_audit_id>"}, ":rej_rcpt_d": {"S": "<rejection_receipt_digest>"}}`

3. **Action 3 — `ConditionCheck` `PK="AUDIT_RECEIPT#<decision_audit_id>"`, `SK="VERIFIED"`:**
   - **`ConditionExpression`:** `#st = :ver AND #sch = :sch AND #aid = :dec_aid AND #et = :rej_et AND #oid = :did AND #pd = :rej_pd AND #md = :md AND #rcptd = :rej_rcpt_d AND #sigd = :sig_d AND #skid = :skid AND #skv = :skv AND #salg = :salg AND #vp = :vp AND #vid = :vid AND #vver = :vver AND #vres = :vres AND #sa = :sa AND #sr = :sr AND #sid = :sid AND #sok = :sok AND #srv = :srv AND #sat = :sat AND #did = :did AND #pid = :pid AND #gen = :gen AND #ctx = :ctx_d AND #sub = :sub`
   - **`ExpressionAttributeNames`:** `{"#st": "status", "#sch": "schema", "#aid": "audit_id", "#et": "event_type", "#oid": "object_id", "#pd": "payload_digest", "#md": "manifest_digest", "#rcptd": "receipt_digest", "#sigd": "signature_digest", "#skid": "signing_key_id", "#skv": "signing_key_version", "#salg": "signature_algorithm", "#vp": "verification_profile", "#vid": "verifier_id", "#vver": "verifier_version", "#vres": "verification_result", "#sa": "sink_account", "#sr": "sink_region", "#sid": "sink_id", "#sok": "sink_object_key", "#srv": "sink_record_version", "#sat": "sink_acceptance_time", "#did": "decision_id", "#pid": "proposal_id", "#gen": "generation", "#ctx": "context_digest", "#sub": "authenticated_subject_ref"}`
   - **`ExpressionAttributeValues`:** `{":ver": {"S": "VERIFIED"}, ":sch": {"S": "iam03b-audit-receipt-v1"}, ":dec_aid": {"S": "<decision_audit_id>"}, ":rej_et": {"S": "ProposalRejectionIntentReserved"}, ":rej_pd": {"S": "<rejection_payload_digest>"}, ":md": {"S": "<manifest_digest>"}, ":rej_rcpt_d": {"S": "<rejection_receipt_digest>"}, ":sig_d": {"S": "<signature_digest>"}, ":skid": {"S": "<signing_key_id>"}, ":skv": {"S": "<signing_key_version>"}, ":salg": {"S": "<signature_algorithm>"}, ":vp": {"S": "SIGNED_MANIFEST_V1"}, ":vid": {"S": "<verifier_id>"}, ":vver": {"S": "<verifier_version>"}, ":vres": {"S": "VERIFIED"}, ":sa": {"S": "<sink_account>"}, ":sr": {"S": "<sink_region>"}, ":sid": {"S": "<sink_id>"}, ":sok": {"S": "<sink_object_key>"}, ":srv": {"S": "<sink_record_version>"}, ":sat": {"S": "<sink_acceptance_time>"}, ":did": {"S": "<decision_id>"}, ":pid": {"S": "<proposal_id>"}, ":gen": {"N": "<generation>"}, ":ctx_d": {"S": "<context_digest>"}, ":sub": {"S": "<authenticated_subject_ref>"}}`

4. **Action 4 — `ConditionCheck` `PK="TRUST#AUDIT_KEY#<signing_key_id>#<signing_key_version>"`, `SK="CONTROL"`:**
   - **`ConditionExpression`:** `#st = :active AND #sv = :tkv_dec`
   - **`ExpressionAttributeNames`:** `{"#st": "status", "#sv": "state_version"}`
   - **`ExpressionAttributeValues`:** `{":active": {"S": "ACTIVE"}, ":tkv_dec": {"N": "<TKV_DEC>"}}`

#### Cryptographic Evidence, Verification Profile & Atomic Trust-Revocation Fence (Policy B)
- **No DynamoDB cryptographic verification:** DynamoDB `ConditionCheck` checks stored equality only; it does **not** verify cryptographic signatures.
- **Mandatory verification profile (`SIGNED_MANIFEST_V1`):** `T5` requires `verification_profile = "SIGNED_MANIFEST_V1"`—mandatory cryptographic signature verification over the signed sink manifest (binding canonical event bytes, `sink_account`, `sink_region`, `sink_id`, `sink_object_key`, `sink_record_version`, and `sink_acceptance_time`). Authoritative sink readback is **supplementary evidence only** and is **not** accepted as a standalone verification profile for `T5`. The separate **Receipt Verifier** validates the signed manifest before conditionally creating `AUDIT_RECEIPT#<decision_audit_id>/VERIFIED` (`attribute_not_exists(PK)`, no TTL, WORM sink retention), and the `T5` finalizer independently re-validates the signed manifest and `receipt_digest` before constructing `T5`.
- **Atomic trust-revocation fence (`T5` vs. `TQ`):** Action 4 serializes `T5` with `TQ` on `TRUST#AUDIT_KEY#<signing_key_id>#<signing_key_version>/CONTROL`. If `TQ` wins first, `T5` fails closed on Action 4 and `Proposal`/`Decision` remain `REJECTION_AUDIT_PENDING`. If `T5` wins first, `Proposal`/`Decision` become sticky `REJECTED` (`PV_rej`, `DV_rej`), `T11-V3` does not recheck the decision key, and `T12-R-V3` checks the release signing key's `AuditKeyTrustControl` at commit time. Policy B never authorizes S3 execution or weakens positive trust controls (`T3`/`T3F`/`T6`/`T7`/`T12-G`).

- **Physical-Key Uniqueness Register:** 4 distinct `(PK, SK)` pairs: `PROPOSAL#<proposal_id>/STATE`, `DECISION#<decision_id>/STATE`, `AUDIT_RECEIPT#<decision_audit_id>/VERIFIED`, `TRUST#AUDIT_KEY#<signing_key_id>#<signing_key_version>/CONTROL`. `RESERVATION` is never accessed.
- **Deadline Invariant:** `T5` does not check `now_upper < decision_deadline`; it may finalize after `decision_deadline` because `T4` accepted and persisted the rejection before the deadline.
- **Lost-Response, Cancellation & Idempotent Finalization:** Strongly read `PROPOSAL#<proposal_id>/STATE`, `DECISION#<decision_id>/STATE`, and `AUDIT_RECEIPT#<decision_audit_id>/VERIFIED`:
  - Both `Proposal` and `Decision` are `REJECTED` with matching `finalization_id`, `rejection_receipt_id == decision_audit_id`, and `rejection_receipt_digest == AuditReceipt.receipt_digest` → recover success (idempotent completion).
  - Both remain `REJECTION_AUDIT_PENDING` at exact `PV_pre`/`DV_pre`, the receipt verifies, and `AuditKeyTrustControl` is `ACTIVE` at `TKV_DEC` → retry identical `T5` transaction.
  - Mismatched pair, missing/invalid receipt, or changed version → fail closed (integrity incident).
- **T5 vs. T8E Concurrency:** `T5` and `T8E` contend on the same `Proposal` and `Decision` keys:
  - **If `T5` wins first:** `Proposal` and `Decision` become `REJECTED`, making `T8E` ineligible; `T11-V3` → `T12-R-V3` release must complete before `T8N`.
  - **If `T8E` wins first:** `T8E` replaces `Reservation` (`generation + 1`) while preserving historical `Proposal`/`Decision` in `REJECTION_AUDIT_PENDING` at unchanged `PV`/`DV`. `T5` remains eligible to finalize the historical rejection; `T11-V3` later fails its `Reservation` `HELD`/`generation` condition without releasing the replacement `Reservation`.

At implementation, code and tests shall reject any mismatch; DynamoDB rejects duplicate item keys in
`TransactWriteItems`.

- **Conflicts, Retries & Lost Responses:**
  - `ClientRequestToken` covers DynamoDB's 10-minute service-side idempotency window; `attribute_not_exists(PK)` and `state_version` remain authoritative after that window.
  - On `TransactionCanceledException` or network timeout, perform strongly consistent `GetItem` reads across all deterministic keys:
    - All expected post-state versions and matching digests present → recover committed result (for `T0`, same execution recovers in-memory `owner_token` only if `owner_token_hash` matches; new processes receive `None` and wait for lease expiry).
    - All pre-state versions intact and `Put` keys absent → retry identical transaction with same `ClientRequestToken` and payload.
    - Mixed/conflicting state → fail closed as integrity incident.

---

### 4.3 T8E — Authorized Early Recovery and Takeover Contract (11 / 14 Actions)

Per [IAM-03B-v1.7.1.md §8 `T8E` (L491–L504)](IAM-03B-v1.7.1.md#L491-L504), Phase 3A, and Phase 7G.4-R2 approved design decisions (Option D identity model; Alt 1; `AuditKeyTrustControl` on `RecoveryAuthorized`; `"ProposalCreated"` literal; permanent `EXEC_ID` reservation), `T8E` atomically replaces an eligible `Reservation` (`generation + 1`), creates `RecoveryRequest` (`RECOVERY_AUDIT_PENDING`), a replacement `Proposal` (`PROPOSAL_AUDIT_PENDING` with retained `workflow_execution_arn` and new UUIDv4 `execution_id`), and `EXEC_ID#<new_execution_id>/RESERVE`, updates `Event` and `EventIdempotency`, and emits deterministic takeover and new-proposal `AuditOutbox` records.

#### Action Counts & Alt 1 Reconciliation
- **`PENDING_APPROVAL` path — 11 actions:** Replaces `v1.7.1`'s 11-action count by omitting `Grant` (A4) and `Execution` (A5) absence checks (`-2`) via Alt 1's `attribute_not_exists(decision_intent_id)` invariant on `Proposal` A2, and adding `AuditKeyTrustControl` (`+1`) + `EXEC_ID#<new_execution_id>/RESERVE` (`+1`). Under valid `T3`/`T6` transactions, neither `Grant` nor `Execution` can exist without a `Decision` and `Proposal` state transition.
- **`APPROVAL_AUDIT_PENDING` path — 14 actions:** `v1.7.1`'s 12 actions + `AuditKeyTrustControl` (`+1`) + `EXEC_ID#<new_execution_id>/RESERVE` (`+1`).
- **`REJECTION_AUDIT_PENDING` path — 14 actions:** `v1.7.1`'s 12 actions (A2 is `ConditionCheck` on `Proposal`, preserving `REJECTION_AUDIT_PENDING` for `T5`) + `AuditKeyTrustControl` (`+1`) + `EXEC_ID#<new_execution_id>/RESERVE` (`+1`).

#### Deterministic Identifiers, Execution Identity & `ClientRequestToken`
- **`recovery_id`:** `hex(H("reservation-recovery-v1", recovery_key_hash, old_proposal_id, decimal(old_generation), old_owner_token_hash, old_context_digest, replacement_context_digest, recovery_payload_digest))`.
- **`new_proposal_id`:** `hex(H("recovery-proposal-v1", recovery_id, decimal(next_event_sequence)))`.
- **`Execution` identity (`execution_id`) & Option D:** Per Option D, `Proposal` persists immutable top-level `workflow_execution_arn` (`S`, retained from trusted orchestration context) and a new CSPRNG UUIDv4 `execution_id` (`S`, issued by `ProposalAuthorizationProvider`), both also bound inside RFC 8785 JCS `context_canonical_json` (`schema = "iam03b-proposal-context-v1"`) and `context_digest = SHA-256("iam03b-context-v1\0" || canonical_context_bytes)`. `T8E` atomically reserves `EXEC_ID#<new_execution_id>/RESERVE` (`attribute_not_exists(PK)`). *(Not yet implemented in `idempotency.py`.)*
- **`grant_id` (Decision-present paths):** `hex(H("iam03b-grant-v1", old_proposal_id, decision_id, decimal(old_generation), old_context_digest))` ([IAM-03B L394](IAM-03B-v1.7.1.md#L394)).
- **`takeover_audit_id`:** `hex(H("iam03b-audit-v1", "ReservationTakeoverCompleted", recovery_id, "1", takeover_payload_digest))`.
- **`new_proposal_audit_id`:** `hex(H("iam03b-audit-v1", "ProposalCreated", new_proposal_id, "1", new_proposal_payload_digest))`.
- **`canonical_expected_version_map` (`IdempotencyStore._jcs_canonicalize`):**
  - `PENDING_APPROVAL`: `{"AUDIT_KEY_TRUST":<TKV_REC>,"EVENT":<EV>,"EVENT_IDEM":<IV>,"PROPOSAL":<PV_old>,"RESERVATION":<RV>}`
  - `APPROVAL_AUDIT_PENDING`: `{"AUDIT_KEY_TRUST":<TKV_REC>,"DECISION":<DV>,"EVENT":<EV>,"EVENT_IDEM":<IV>,"PROPOSAL":<PV_old>,"RESERVATION":<RV>}`
  - `REJECTION_AUDIT_PENDING`: `{"AUDIT_KEY_TRUST":<TKV_REC>,"DECISION":<DV_pre>,"EVENT":<EV>,"EVENT_IDEM":<IV>,"PROPOSAL":<PV_pre>,"RESERVATION":<RV>}`
- **`ClientRequestToken`:** First 32 lowercase hex chars of `H("iam03b-txn-v1", "T8E", recovery_id, txn_payload_digest, canonical_expected_version_map)`, where `txn_payload_digest` is the canonical `T8E` transaction payload digest (distinct from `recovery_payload_digest`, `takeover_payload_digest`, and `new_proposal_payload_digest`).

#### Ordered `TransactWriteItems` Actions (All `(PK, SK)` Targets Distinct)

1. **A1 (`Update` `PK="RESERVATION#<canonical_bucket_key>"`, `SK="LOCK"` — all paths):**
   - **Cond:** `#st = :held AND #sv = :rv AND #pid = :old_pid AND #gen = :old_gen AND #own = :old_own_h AND #ctx = :old_ctx_d`
   - **Upd:** `SET #pid = :new_pid, #gen = #gen + :one, #own = :new_own_h, #ctx = :new_ctx_d, #ddl = :new_ddl, #sv = #sv + :one`
   - **Names:** `{"#st":"status","#sv":"state_version","#pid":"proposal_id","#gen":"generation","#own":"owner_token_hash","#ctx":"context_digest","#ddl":"deadline"}`
   - **Values:** `{":held":{"S":"HELD"},":rv":{"N":"<RV>"},":one":{"N":"1"},":old_pid":{"S":"<old_pid>"},":old_gen":{"N":"<old_gen>"},":old_own_h":{"S":"<old_own_h>"},":old_ctx_d":{"S":"<old_ctx_d>"},":new_pid":{"S":"<new_pid>"},":new_own_h":{"S":"<new_own_h>"},":new_ctx_d":{"S":"<new_ctx_d>"},":new_ddl":{"N":"<new_deadline>"}}`
   - **Pre → Post:** `HELD` (`RV`, `old_gen`) → `HELD` (`RV + 1`, `old_gen + 1`, `new_pid`).
   - **Clean-`HELD` Invariant (Structural Induction):** Base cases `T1` (`Put` with only the 8 core attributes) and `T8N`/`T8N-Q` (`REMOVE`ing all 12/17 prior-generation lifecycle, release, and quarantine-release attributes) produce a clean `HELD` item; inductive step `T8E` preserves `HELD` and writes none of those 17 attributes (while every transaction that writes them transitions `Reservation.status` out of `HELD`). `T8E` therefore requires no `REMOVE` clause, preserving its exact `11` / `14` action counts and `ConditionExpression`s. Any legacy pre-F6 `HELD` item requires `SCHEMA_MIGRATION`, not implicit cleanup by `T8E`.
2. **A2 (`PK="PROPOSAL#<old_pid>"`, `SK="STATE"` — path-specific):**
   - **`PENDING_APPROVAL` (`Update`):**
     - **Cond:** `#st = :pa AND #sv = :pv_old AND #pid = :old_pid AND #blk_gen = :old_gen AND #ctx = :old_ctx_d AND attribute_not_exists(#intent_id)`
     - **Upd:** `SET #st = :sup_pend, #sv = #sv + :one, #recid = :rec_id`
     - **Names:** `{"#st":"status","#sv":"state_version","#pid":"proposal_id","#blk_gen":"bucket_lock_generation","#ctx":"context_digest","#intent_id":"decision_intent_id","#recid":"recovery_id"}`
     - **Values:** `{":pa":{"S":"PENDING_APPROVAL"},":pv_old":{"N":"<PV_old>"},":one":{"N":"1"},":old_pid":{"S":"<old_pid>"},":old_gen":{"N":"<old_gen>"},":old_ctx_d":{"S":"<old_ctx_d>"},":sup_pend":{"S":"SUPERSEDED_AUDIT_PENDING"},":rec_id":{"S":"<recovery_id>"}}`
   - **`APPROVAL_AUDIT_PENDING` (`Update`):**
     - **Cond:** `#st = :ap AND #sv = :pv_old AND #pid = :old_pid AND #blk_gen = :old_gen AND #ctx = :old_ctx_d AND #intent_id = :did`
     - **Upd:** `SET #st = :sup_pend, #sv = #sv + :one, #recid = :rec_id` (`PV_old` → `PV_old + 1`).
   - **`REJECTION_AUDIT_PENDING` (`ConditionCheck` — no mutation):**
     - **Cond:** `#st = :rp AND #sv = :pv_pre AND #pid = :old_pid AND #blk_gen = :old_gen AND #ctx = :old_ctx_d AND #intent_id = :did` (`:rp = {"S":"REJECTION_AUDIT_PENDING"}`; `PV_pre` unchanged for `T5`).
3. **A3 (`ConditionCheck` `PK="DECISION#<did>"`, `SK="STATE"` — `APPROVAL_AUDIT_PENDING` & `REJECTION_AUDIT_PENDING` only; omitted on `PENDING_APPROVAL`):**
   - **Cond (`APPROVAL_AUDIT_PENDING`):** `#st = :ap AND #sv = :dv AND #dec = :adec AND #did = :did AND #pid = :old_pid AND #gen = :old_gen AND #ctx = :old_ctx_d` (`:adec = {"S":"APPROVE"}`).
   - **Cond (`REJECTION_AUDIT_PENDING`):** `#st = :rp AND #sv = :dv_pre AND #dec = :rdec AND #did = :did AND #pid = :old_pid AND #gen = :old_gen AND #ctx = :old_ctx_d` (`:rdec = {"S":"REJECT"}`).
4. **A4 (`ConditionCheck` `PK="GRANT#<grant_id>"`, `SK="STATE"` — Decision-present paths only; omitted on `PENDING_APPROVAL`):**
   - **Cond:** `attribute_not_exists(PK)` (`grant_id` derived from `H("iam03b-grant-v1", old_pid, did, old_gen, old_ctx_d)`).
5. **A5 (`ConditionCheck` `PK="EXECUTION#<execution_id>"`, `SK="STATE"` — Decision-present paths only; omitted on `PENDING_APPROVAL`):**
   - **Cond:** `attribute_not_exists(PK)` (`execution_id` from `ProposalContext.execution_id`).
6. **A6 (`ConditionCheck` `PK="AUDIT_RECEIPT#<recovery_auth_aid>"`, `SK="VERIFIED"` — all paths):**
   - **Cond:** `#st = :ver AND #sch = :sch AND #aid = :rarid AND #et = :ra_et AND #oid = :rec_id AND #pd = :ra_pd AND #md = :ra_md AND #rcptd = :ra_rcpt_d AND #sigd = :ra_sig_d AND #skid = :rec_skid AND #skv = :rec_skv AND #salg = :ra_salg AND #vp = :vp AND #vid = :vid AND #vver = :vver AND #vres = :ver AND #srv = :srv_ra AND #pid = :old_pid AND #gen = :old_gen AND #ctx = :old_ctx_d` (`:ra_et = {"S":"RecoveryAuthorized"}`, `:vp = {"S":"SIGNED_MANIFEST_V1"}`).
7. **A6-Trust (`ConditionCheck` `PK="TRUST#AUDIT_KEY#<rec_skid>#<rec_skv>"`, `SK="CONTROL"` — all paths):**
   - **Cond:** `#st = :active AND #sv = :tkv_rec`
   - **Names:** `{"#st":"status","#sv":"state_version"}`
   - **Values:** `{":active":{"S":"ACTIVE"},":tkv_rec":{"N":"<TKV_REC>"}}`
8. **A7 (`Put` `PK="RECOVERY#<recovery_id>"`, `SK="STATE"` — all paths):**
   - **Cond:** `attribute_not_exists(PK)`
   - **Item:** `recovery_id`, `old_proposal_id`, `new_proposal_id`, `old_generation` (`N`), `new_generation` (`N`: `old_gen + 1`), `old_reservation_version` (`N`: `RV`), `recovery_payload_digest`, `status = "RECOVERY_AUDIT_PENDING"`, `recovery_state_version = 1` (`N`), `recovery_auth_receipt_id = <recovery_auth_aid>`.
9. **A8 (`Update` `PK="EVENT#<scoped_event_key>"`, `SK="STATE"` — all paths):**
   - **Cond:** `#oed = :ev_d AND #sv = :ev AND #pseq = :old_seq AND #lep = :exp_ep`
   - **Upd:** `SET #pid = :new_pid, #pseq = #pseq + :one, #sv = #sv + :one`
   - **Names:** `{"#oed":"original_event_digest","#sv":"state_version","#pseq":"proposal_sequence","#lep":"lease_epoch","#pid":"proposal_id"}`
   - **Values:** `{":ev_d":{"S":"<original_event_digest>"},":ev":{"N":"<EV>"},":old_seq":{"N":"<old_seq>"},":exp_ep":{"N":"<expected_epoch>"},":new_pid":{"S":"<new_pid>"},":one":{"N":"1"}}`
10. **A9 (`Update` `PK="EVENT_IDEM#<scoped_event_key>"`, `SK="INTAKE"` — all paths):**
    - **Cond:** `#oed = :ev_d AND #sv = :iv AND #pseq = :old_seq`
    - **Upd:** `SET #recid = :rec_id, #pid = :new_pid, #pseq = #pseq + :one, #sv = #sv + :one`
    - **Names:** `{"#oed":"original_event_digest","#sv":"state_version","#pseq":"proposal_sequence","#recid":"recovery_id","#pid":"proposal_id"}`
    - **Values:** `{":ev_d":{"S":"<original_event_digest>"},":iv":{"N":"<IV>"},":old_seq":{"N":"<old_seq>"},":rec_id":{"S":"<recovery_id>"},":new_pid":{"S":"<new_pid>"},":one":{"N":"1"}}`
11. **A10 (`Put` `PK="PROPOSAL#<new_pid>"`, `SK="STATE"` — all paths):**
    - **Cond:** `attribute_not_exists(PK)`
    - **Item:** Replacement `Proposal` (`status = "PROPOSAL_AUDIT_PENDING"`, `state_version = 1`, `bucket_lock_generation = old_gen + 1`, `workflow_execution_arn` retained, new UUIDv4 `execution_id`, `context_canonical_json`, `context_digest = <new_ctx_d>`, `original_event_digest`, `decision_deadline = <new_deadline>`).
12. **A10-Exec (`Put` `PK="EXEC_ID#<new_execution_id>"`, `SK="RESERVE"` — all paths):**
    - **Cond:** `attribute_not_exists(PK)` → `execution_id = <new_execution_id>`, `proposal_id = <new_pid>`, `workflow_execution_arn`, `context_digest = <new_ctx_d>`, `status = "RESERVED"`.
13. **A11 (`Put` `PK="AUDIT#<takeover_aid>"`, `SK="OUTBOX"` — all paths):**
    - **Cond:** `attribute_not_exists(PK)`
    - **Item:** `audit_id = <takeover_aid>`, `event_type = "ReservationTakeoverCompleted"`, `object_id = <recovery_id>`, `state_version = 1`, `payload_digest = <takeover_pd>`, `canonical_payload`, `delivery_state = "PENDING"`.
14. **A12 (`Put` `PK="AUDIT#<new_proposal_aid>"`, `SK="OUTBOX"` — all paths):**
    - **Cond:** `attribute_not_exists(PK)`
    - **Item:** `audit_id = <new_proposal_aid>`, `event_type = "ProposalCreated"`, `object_id = <new_pid>`, `state_version = 1`, `payload_digest = <new_prop_pd>`, `canonical_payload`, `delivery_state = "PENDING"`.

#### Races, Lost-Response Recovery & Stale-Worker Fencing
- **Races:**
  - **`T8E` vs. `T5`:** Contend on `PROPOSAL#<old_pid>/STATE` and `DECISION#<did>/STATE`; if `T5` commits `REJECTED` first, `T8E` fails; if `T8E` commits first, `Proposal`/`Decision` stay `REJECTION_AUDIT_PENDING` for `T5` while `T11-V3` later fails its `Reservation` `HELD`/`generation` check.
  - **`T8E` vs. `T3` / `T3X`:** Contend on `PROPOSAL#<old_pid>/STATE` and `RESERVATION#<canonical_bucket_key>/LOCK`; at most one commits.
  - **`T8E` vs. `T1E` / `T11`:** `T8E` is **ineligible** in `PROPOSAL_AUDIT_PENDING`, `EXPIRY_AUDIT_PENDING`, `APPROVED`, `APPROVED_HOLD`, `EXECUTING`, `RELEASE_AUDIT_PENDING`, and `RELEASED`.
  - **`T8E` vs. `TQ`:** Serialize on `TRUST#AUDIT_KEY#<rec_skid>#<rec_skv>/CONTROL` (A6-Trust); if `TQ` commits first, `T8E` fails closed.
- **Stale-worker & lease fencing:** A8 (`lease_epoch = :expected_epoch`, `state_version = :ev`) and A1 (`owner_token_hash`, `generation`, `RV`) reject stale workers.
- **Lost-response recovery & retry classification:** Strongly read `RECOVERY#<recovery_id>/STATE`, `PROPOSAL#<old_pid>/STATE`, `PROPOSAL#<new_pid>/STATE`, `RESERVATION#<canonical_bucket_key>/LOCK`, `EVENT`, `EVENT_IDEM`, and both outboxes:
  - All post-state records match `recovery_id` and `old_gen + 1` → recover committed takeover.
  - All pre-state versions remain intact, `A6-Trust` is `ACTIVE`, and all deterministic `Put` keys (`A7`, `A10`, `A11`, `A12`) are absent → retry identical `T8E` with same `ClientRequestToken`.
  - Mixed state or version mismatch → fail closed as integrity incident.

---

### 4.4 T8N — Normal Reacquisition After Terminal Release Contract (10 / 13 Actions)

Per [IAM-03B-v1.7.1.md §8 `T8N` (L471–L489)](IAM-03B-v1.7.1.md#L471-L489), Phase 4A, and Phase 7G.4-R2 approved design decisions (Alt 1 on `V1`; `reacquisition-proposal-v1`; `ReservationReleaseRequested`; `lease_epoch` on A8 + `AuditKeyTrustControl` on release key; Option D `Proposal` + `EXEC_ID#<new_execution_id>/RESERVE`; `"ProposalCreated"`), `T8N` re-acquires a `RELEASED` `Reservation` (`HELD` at `old_generation + 1`) across paths `V1`–`V6`.

#### Action Counts & Path Structure (`V1`–`V6`)
- **`V1` (Proposal creation / normal expiry, no `Decision`) — 10 actions:** Replaces `v1.7.1`'s 10-action count by omitting `Grant` (A6) and `Execution` (A7) absence checks (`-2`) via Alt 1 (`status = "EXPIRED"` + `attribute_not_exists(decision_intent_id)` on `Proposal` A4) and adding release-key `AuditKeyTrustControl` (`+1`) + `EXEC_ID#<new_execution_id>/RESERVE` (`+1`).
- **`V2`–`V6` (Decision-bearing paths) — 13 actions each:** `v1.7.1`'s 11 actions + release-key `AuditKeyTrustControl` (`+1`) + `EXEC_ID#<new_execution_id>/RESERVE` (`+1`).
  - `V2`: Approval expiry (`T12-A`); `V3`: Rejection (`T5` sticky `REJECTED` per Policy B); `V4`: Grant expiry (`T12-G`); `V5`: Grant revocation (`T13F`, preserving `GrantIssued` exclusion per [IAM-03B §15.11](IAM-03B-v1.7.1.md#L939-L941)); `V6`: Terminal execution (`T10F`).

#### Deterministic Identifiers, Retry Conditions & `ClientRequestToken`
- **`new_proposal_id`:** `hex(H("reacquisition-proposal-v1", scoped_event_key, decimal(next_proposal_sequence), current_attempt_id, new_context_digest))`, using `H(domain, fields...) = SHA-256(domain_ascii || 0x00 || (uint64_be(byte_length(field)) || field_bytes)*)`.
- **Mandatory retry conditions:**
  - `T8N` A8 and A9 **must** condition on persisted `current_attempt_id = :attempt_id`.
  - Retries of the same logical reacquisition **must** reuse the identical `new_context_digest` representing the same `ProposalContext` (including identical `workflow_execution_arn`, `execution_id`, and `deadline_hex`).
  - `next_proposal_sequence` (`old_seq + 1`) **must** be derived from persisted `proposal_sequence` state and remain stable across pre-commit retries.
- **`new_proposal_audit_id`:** `hex(H("iam03b-audit-v1", "ProposalCreated", new_proposal_id, "1", new_proposal_payload_digest))`.
- **`canonical_expected_version_map` (`IdempotencyStore._jcs_canonicalize`):**
  - `V1`: `{"AUDIT_KEY_TRUST":<TKV_REL>,"EVENT":<EV>,"EVENT_IDEM":<IV>,"PROPOSAL":<PV>,"RESERVATION":<RV_rel>}`
  - `V2`–`V3`: `{"AUDIT_KEY_TRUST":<TKV_REL>,"DECISION":<DV>,"EVENT":<EV>,"EVENT_IDEM":<IV>,"PROPOSAL":<PV>,"RESERVATION":<RV_rel>}`
  - `V4`–`V5`: `{"AUDIT_KEY_TRUST":<TKV_REL>,"DECISION":<DV>,"EVENT":<EV>,"EVENT_IDEM":<IV>,"GRANT":<GV>,"PROPOSAL":<PV>,"RESERVATION":<RV_rel>}`
  - `V6`: `{"AUDIT_KEY_TRUST":<TKV_REL>,"DECISION":<DV>,"EVENT":<EV>,"EVENT_IDEM":<IV>,"EXECUTION":<XV>,"GRANT":<GV>,"PROPOSAL":<PV>,"RESERVATION":<RV_rel>}`
- **`ClientRequestToken`:** First 32 lowercase hex chars of `H("iam03b-txn-v1", variant_id, new_proposal_id, txn_payload_digest, canonical_expected_version_map)` (`variant_id` in `T8N-V1`..`T8N-V6`).

#### Ordered `TransactWriteItems` Actions (All `(PK, SK)` Targets Distinct)

1. **A1 (`Update` `PK="RESERVATION#<canonical_bucket_key>"`, `SK="LOCK"` — all paths):**
   - **Cond:** `#st = :released AND #sv = :rv_rel AND #pid = :old_pid AND #gen = :old_gen AND #own = :old_own_h AND #ctx = :old_ctx_d AND #raid = :raid AND #rpd = :rpd`
   - **Upd:** `SET #st = :held, #pid = :new_pid, #gen = #gen + :one, #own = :new_own_h, #ctx = :new_ctx_d, #ddl = :new_ddl, #sv = #sv + :one REMOVE #old_rv, #trid, #eid, #gid, #xid, #revid, #rid, #raid, #rpd, #rrid, #rrd, #fid`
   - **Names:** `{"#st":"status","#sv":"state_version","#pid":"proposal_id","#gen":"generation","#own":"owner_token_hash","#ctx":"context_digest","#ddl":"deadline","#old_rv":"old_reservation_version","#trid":"terminal_receipt_id","#eid":"expiry_intent_id","#gid":"grant_id","#xid":"execution_id","#revid":"revocation_id","#rid":"release_id","#raid":"release_audit_id","#rpd":"release_payload_digest","#rrid":"release_receipt_id","#rrd":"release_receipt_digest","#fid":"finalization_id"}`
   - **Pre → Post:** `RELEASED` (`RV_rel`, `old_gen`) → `HELD` (`RV_rel + 1`, `old_gen + 1`, `new_pid`).
2. **A2 (`ConditionCheck` `PK="AUDIT_RECEIPT#<release_audit_id>"`, `SK="VERIFIED"` — all paths; no TTL):**
   - **Cond:** `#st = :ver AND #sch = :sch AND #aid = :raid AND #et = :rel_et AND #oid = :rid AND #pd = :rpd AND #rcptd = :rel_rcpt_d AND #vp = :vp AND #skid = :rel_skid AND #skv = :rel_skv AND #srv = :srv_rel AND #pid = :old_pid AND #gen = :old_gen AND #ctx = :old_ctx_d` (`:rel_et = {"S":"ReservationReleaseRequested"}`, `:vp = {"S":"SIGNED_MANIFEST_V1"}`).
3. **A2-Trust (`ConditionCheck` `PK="TRUST#AUDIT_KEY#<rel_skid>#<rel_skv>"`, `SK="CONTROL"` — all paths):**
   - **Cond:** `#st = :active AND #sv = :tkv_rel` (`{"#st":"status","#sv":"state_version"}`; `{":active":{"S":"ACTIVE"},":tkv_rel":{"N":"<TKV_REL>"}}`).
4. **A3 (`ConditionCheck` `PK="AUDIT_RECEIPT#<terminal_audit_id>"`, `SK="VERIFIED"` — all paths):**
   - **Cond:** `#st = :ver AND #aid = :term_aid AND #et = :term_et AND #pd = :term_pd AND #rcptd = :term_rcpt_d AND #srv = :srv_term AND #pid = :old_pid AND #gen = :old_gen AND #ctx = :old_ctx_d` (`V3` checks `ProposalRejectionIntentReserved` without rechecking decision signing-key trust per Policy B; `V5` checks `GrantRevoked` and excludes `GrantIssued`).
5. **A4 (`ConditionCheck` `PK="PROPOSAL#<old_pid>"`, `SK="STATE"` — all paths):**
   - **`V1`:** `#st = :expd AND #sv = :pv AND #pid = :old_pid AND #blk_gen = :old_gen AND #ctx = :old_ctx_d AND attribute_not_exists(#intent_id)` (`:expd = {"S":"EXPIRED"}`).
   - **`V2`:** `#st = :expd AND #sv = :pv AND #pid = :old_pid AND #blk_gen = :old_gen AND #ctx = :old_ctx_d AND #intent_id = :did`.
   - **`V3`:** `#st = :rej AND #sv = :pv AND #pid = :old_pid AND #blk_gen = :old_gen AND #ctx = :old_ctx_d AND #intent_id = :did AND #rrid = :term_aid AND #rrd = :term_rcpt_d`.
   - **`V4`–`V6`:** `#st = :appd AND #sv = :pv AND #pid = :old_pid AND #blk_gen = :old_gen AND #ctx = :old_ctx_d AND #intent_id = :did` (`:appd = {"S":"APPROVED"}`).
6. **A5 (`ConditionCheck` `PK="DECISION#<did>"`, `SK="STATE"` — `V2`–`V6` only; omitted on `V1`):**
   - **Cond:** `#st = :dec_st AND #sv = :dv AND #did = :did AND #pid = :old_pid AND #gen = :old_gen AND #ctx = :old_ctx_d` (`V2` `APPROVAL_EXPIRED`; `V3` `REJECTED` + `decision = "REJECT"` + `#rrid`/`#rrd`; `V4`–`V6` `APPROVAL_CONFIRMED`).
7. **A6 (`ConditionCheck` `PK="GRANT#<grant_id>"`, `SK="STATE"` — `V2`–`V6` only; omitted on `V1`):**
   - **`V2`–`V3`:** `attribute_not_exists(PK)` (`grant_id = hex(H("iam03b-grant-v1", old_pid, did, decimal(old_gen), old_ctx_d))`).
   - **`V4`:** `#st = :g_expd AND #sv = :gv AND #pid = :old_pid AND #did = :did AND #gen = :old_gen AND #ctx = :old_ctx_d` (`EXPIRED`).
   - **`V5`:** `#st = :g_rev AND #sv = :gv ...` (`REVOKED`).
   - **`V6`:** `#st = :g_cons AND #sv = :gv AND #xid = :xid ...` (`CONSUMED`).
8. **A7 (`ConditionCheck` `PK="EXECUTION#<execution_id>"`, `SK="STATE"` — `V2`–`V6` only; omitted on `V1`):**
   - **`V2`–`V5`:** `attribute_not_exists(PK)` (`execution_id` from `ProposalContext.execution_id`).
   - **`V6`:** `#st IN (:dry_done, :exec_ver, :exec_fail) AND #sv = :xv AND #gid = :gid AND #pid = :old_pid AND #gen = :old_gen AND #ctx = :old_ctx_d`.
9. **A8 (`Update` `PK="EVENT#<scoped_event_key>"`, `SK="STATE"` — all paths):**
   - **Cond:** `#oed = :ev_d AND #sv = :ev AND #pseq = :old_seq AND #aid = :attempt_id AND #lep = :exp_ep` *(distinct from `Reservation.generation`)*
   - **Upd:** `SET #pid = :new_pid, #pseq = #pseq + :one, #sv = #sv + :one`
10. **A9 (`Update` `PK="EVENT_IDEM#<scoped_event_key>"`, `SK="INTAKE"` — all paths):**
    - **Cond:** `#oed = :ev_d AND #sv = :iv AND #pseq = :old_seq AND #aid = :attempt_id`
    - **Upd:** `SET #pid = :new_pid, #pseq = #pseq + :one, #sv = #sv + :one`
11. **A10 (`Put` `PK="PROPOSAL#<new_pid>"`, `SK="STATE"` — all paths):**
    - **Cond:** `attribute_not_exists(PK)` → `status = "PROPOSAL_AUDIT_PENDING"`, `state_version = 1`, `bucket_lock_generation = old_gen + 1`, `workflow_execution_arn` retained, new UUIDv4 `execution_id`, `context_canonical_json`, `context_digest = <new_ctx_d>`, `original_event_digest`, `decision_deadline = <new_ddl>`.
12. **A10-Exec (`Put` `PK="EXEC_ID#<new_execution_id>"`, `SK="RESERVE"` — all paths):**
    - **Cond:** `attribute_not_exists(PK)` → `execution_id = <new_execution_id>`, `proposal_id = <new_pid>`, `workflow_execution_arn`, `context_digest = <new_ctx_d>`, `status = "RESERVED"`.
13. **A11 (`Put` `PK="AUDIT#<new_proposal_aid>"`, `SK="OUTBOX"` — all paths):**
    - **Cond:** `attribute_not_exists(PK)` → `event_type = "ProposalCreated"`, `object_id = <new_pid>`, `state_version = 1`, `payload_digest = <new_prop_pd>`, `canonical_payload`, `delivery_state = "PENDING"`.

#### Races & Lost-Response Recovery
- **Disjointness & races:** `T8N` requires `Reservation.status = RELEASED` and is therefore mutually exclusive with `T8E`, `T5`, `T3`, `T3X`, `T1E`, and `T11`. `T8N` vs. `TQ` (release key) serializes on `A2-Trust`: if `TQ` commits first, `T8N` fails closed and `Reservation` remains `RELEASED`.
- **Lost-response recovery (`T8N-V1`–`T8N-V6`):** Strongly read (`ConsistentRead=True`) `Reservation`, `Event`, `EventIdempotency`, `PROPOSAL#<new_pid>/STATE` (`A10`), `EXEC_ID#<new_execution_id>/RESERVE` (`A10-Exec`), `AUDIT#<new_proposal_aid>/OUTBOX` (`A11`), `AUDIT_RECEIPT#<new_proposal_aid>/VERIFIED`, `TRUST#AUDIT_KEY#<rel_skid>#<rel_skv>/CONTROL` (`A2-Trust`), and variant `ConditionCheck` targets (`A2`–`A7`):
  - **Committed:**
    - `Reservation`: `status = "HELD"`, `proposal_id = new_pid`, `generation = old_gen + 1`, `owner_token_hash = new_own_h`, `context_digest = new_ctx_d`, `deadline = new_ddl`, `state_version = RV_rel + 1`, and all 12 prior-generation attributes removed.
    - `Event` (`A8`): `proposal_id = new_pid`, `proposal_sequence = old_seq + 1`, `state_version = EV + 1`, `original_event_digest = ev_d`, `current_attempt_id = attempt_id`, `lease_epoch = exp_ep`.
    - `EventIdempotency` (`A9`): `proposal_id = new_pid`, `proposal_sequence = old_seq + 1`, `state_version = IV + 1`, `original_event_digest = ev_d`, `current_attempt_id = attempt_id`.
    - `Proposal` (`A10`): `proposal_id = new_pid`, `execution_id = new_execution_id`, `workflow_execution_arn = wf_arn`, `context_digest = new_ctx_d`, `bucket_lock_generation = old_gen + 1`, `original_event_digest = ev_d`, `decision_deadline = new_ddl`, `status = "PROPOSAL_AUDIT_PENDING"`, `state_version = 1`.
    - `EXEC_ID` (`A10-Exec`): `execution_id = new_execution_id`, `proposal_id = new_pid`, `workflow_execution_arn = wf_arn`, `context_digest = new_ctx_d`, `status = "RESERVED"`.
    - `AuditOutbox` (`A11`) / `AuditReceipt` (`F6-01`, `F6-02`): All post-F6 `A11` `AuditOutbox` items begin at `state_version = 1`. Committed recovery accepts **either** `AUDIT#<new_proposal_aid>/OUTBOX` present with `audit_id = new_proposal_aid`, `event_type = "ProposalCreated"`, `object_id = new_pid`, `payload_digest = new_prop_pd`, and one of three exact lifecycle states: `(1) delivery_state = "PENDING", attribute_not_exists(archived_at), state_version = 1`, `(2) delivery_state = "DELIVERED", attribute_not_exists(archived_at), state_version = 1`, or `(3) delivery_state = "DELIVERED", attribute_exists(archived_at), archive_receipt_id = new_proposal_aid, archive_payload_digest = new_prop_pd, state_version = 2` *(if a legacy `OUTBOX` item was previously migrated via `SCHEMA_MIGRATION`, its `state_version` reflects that recorded migration increment)*; **or** (when `OUTBOX` was legitimately removed by Retention Remover per `§5` — absence of `OUTBOX` is accepted **only** in this case) `AUDIT_RECEIPT#<new_proposal_aid>/VERIFIED` exists with `schema = "iam03b-audit-receipt-v1"`, `schema_version = "iam03b-v1"`, `status = "VERIFIED"`, `verification_result = "VERIFIED"`, `verification_profile = "SIGNED_MANIFEST_V1"`, `audit_id = new_proposal_aid`, `event_type = "ProposalCreated"`, `object_id = new_pid`, `payload_digest = new_prop_pd`, `proposal_id = new_pid`, `generation = old_gen + 1`, `context_digest = new_ctx_d`, `decision_id = null`, `authenticated_subject_ref = null`, non-empty `manifest_digest`, `signature_digest`, `signing_key_id`, `signing_key_version`, `signature_algorithm`, `verifier_id`, `verifier_version`, `sink_account`, `sink_region`, `sink_id`, `sink_object_key`, `sink_record_version`, `sink_acceptance_time`, and `receipt_digest` equal to the independently recomputed 26-field JCS SHA-256 digest defined in `§4.2` (`sha256(canonical_audit_receipt_bytes).hexdigest()`, distinct from `payload_digest`, and bound to `audit_id = new_proposal_aid` and `payload_digest = new_prop_pd`; note that `manifest_digest` / `signature_digest` internal byte layouts remain governed by the `SIGNED_MANIFEST_V1` Receipt Verifier contract rather than re-derived by `T8N` recovery). Any mismatched receipt, failed `receipt_digest` recomputation, contradictory `AuditOutbox`, or missing evidence **fails closed**.
  - **Retryable (Uncommitted):** Permitted **only** if `Reservation` remains `RELEASED` (`state_version = RV_rel`, `generation = old_gen`, `proposal_id = old_pid`, `owner_token_hash = old_own_h`, `context_digest = old_ctx_d`, `release_id`, `release_audit_id`, `release_payload_digest`), `Event` (`EV`, `old_seq`, `ev_d`, `attempt_id`, `exp_ep`) and `EventIdempotency` (`IV`, `old_seq`, `ev_d`, `attempt_id`) remain at pre-versions, `A2-Trust` is `ACTIVE` at `TKV_REL`, `A2` (`AUDIT_RECEIPT#<release_audit_id>/VERIFIED`) is `VERIFIED` (`"ReservationReleaseRequested"`), **all three** deterministic `Put` targets (`A10`, `A10-Exec`, `A11`) **and** `AUDIT_RECEIPT#<new_proposal_aid>/VERIFIED` are **absent**, and the exact variant preconditions below hold. Retries must preserve byte-identical `new_proposal_id`, `new_execution_id`, `new_context_digest`, `workflow_execution_arn`, `new_proposal_audit_id`, `ClientRequestToken`, and `canonical_txn_spec`:

| Variant | `A3` Terminal Receipt (`VERIFIED`) | `A4` `Proposal` (`old_pid`) | `A5` `Decision` (`did`) | `A6` `Grant` (`grant_id`) | `A7` `Execution` (`execution_id`) |
|---|---|---|---|---|---|
| **`T8N-V1`** | `ProposalExpired` | `EXPIRED` (`PV`, `attribute_not_exists(decision_intent_id)`) | *(Omitted)* | *(Omitted)* | *(Omitted)* |
| **`T8N-V2`** | `ApprovalExpired` | `EXPIRED` (`PV`, `decision_intent_id = did`) | `APPROVAL_EXPIRED` (`DV`) | Absent (`attribute_not_exists(PK)`) | Absent (`attribute_not_exists(PK)`) |
| **`T8N-V3`** | `ProposalRejectionIntentReserved` *(Policy B)* | `REJECTED` (`PV`, `did`, `rejection_receipt_*`) | `REJECTED` (`DV`, `REJECT`, `rejection_receipt_*`) | Absent (`attribute_not_exists(PK)`) | Absent (`attribute_not_exists(PK)`) |
| **`T8N-V4`** | `GrantExpired` | `APPROVED` (`PV`, `decision_intent_id = did`) | `APPROVAL_CONFIRMED` (`DV`) | `EXPIRED` (`GV`) | Absent (`attribute_not_exists(PK)`) |
| **`T8N-V5`** | `GrantRevoked` *(`GrantIssued` excluded)* | `APPROVED` (`PV`, `decision_intent_id = did`) | `APPROVAL_CONFIRMED` (`DV`) | `REVOKED` (`GV`) | Absent (`attribute_not_exists(PK)`) |
| **`T8N-V6`** | Terminal execution receipt | `APPROVED` (`PV`, `decision_intent_id = did`) | `APPROVAL_CONFIRMED` (`DV`) | `CONSUMED` (`GV`, `execution_id = xid`) | `DRY_RUN_COMPLETED \| EXECUTION_VERIFIED \| EXECUTION_FAILED` (`XV`) |

  - **Collision (Fail-Closed):** Any of `A10`, `A10-Exec`, `A11`, or `AUDIT_RECEIPT#<new_proposal_aid>/VERIFIED` exists while pre-state remains, or `EXEC_ID` mismatches → fail closed as an integrity/collision incident (never overwrite `EXEC_ID` or reuse `new_execution_id`).
  - **Mixed-State / Stale (Fail-Closed):** Any pre-version (`RV_rel`, `EV`, `IV`, `TKV_REL`), `lease_epoch`, `TrustControl`, or `V1`–`V6` `ConditionCheck` mismatch → fail closed (never reuse the old `ClientRequestToken`).

---

### 4.5 T12-P — Proposal Creation / Normal Expiry Finalization Contract (4 / 5 Actions)

Per [IAM-03B-v1.7.1.md §8 `T12-P` (L587)](IAM-03B-v1.7.1.md#L587) and the Phase 5A approved design decisions (D1: `T12-P-T1X` vs `T12-P-T1E`; D2: expiry-key `AuditKeyTrustControl`; D3: `ProposalExpiryIntentReserved`; D4: JCS-ordered `finalization_id`), `T12-P` finalizes `Proposal` (`PROPOSAL_EXPIRED_AUDIT_PENDING` or `EXPIRY_AUDIT_PENDING` → `EXPIRED`) and `ExpiryIntent` (`PENDING` → `AUDIT_CONFIRMED`). `Reservation` is **not** modified by `T12-P` (it remains `EXPIRY_AUDIT_PENDING` for `T11-V1` → `T12-R-V1`).

#### Variants & Action Counts
- **`T12-P-T1X` (`4` actions with `TrustControl`; `3` without):** Finalizes `T1X` (`PROPOSAL_EXPIRED_AUDIT_PENDING` → `EXPIRED`) using the expiry `AuditReceipt` only (no proposal-creation receipt exists; expiry receipt binds the unresolved creation attempt and full proposal/context digest).
- **`T12-P-T1E` (`5` actions with `TrustControl`; `4` without):** Finalizes `T1E` (`EXPIRY_AUDIT_PENDING` → `EXPIRED`) using both the expiry `AuditReceipt` and the proposal-creation `AuditReceipt`.
- **D2 TrustControl rule:** Only the **expiry receipt signing key** (`<exp_skid>#<exp_skv>`) receives an atomic `TrustControl` check (`TRUST#AUDIT_KEY#<exp_skid>#<exp_skv>/CONTROL`). Do **not** add a second `TrustControl` check for the proposal-creation receipt key (it was already verified during `T1F`).

#### Deterministic Identifiers, Canonicalization & `ClientRequestToken`
- **Approved `event_type` literals:** `"ProposalExpiryIntentReserved"` (`T1X`/`T1E` expiry `AuditOutbox` and `AuditReceipt`) and `"ProposalCreated"` (`T1`/`T8E`/`T8N`/`T8N-Q` proposal-creation `AuditOutbox` and `AuditReceipt`).
- **`finalization_id` (D4):**
  ```text
  finalization_id = hex(H("proposal-expiry-finalize-v1", proposal_id, expiry_id, canonical_required_receipt_digests, decimal(PV_pre)))
  ```
  - `H(domain, fields...) = SHA-256(domain_ascii || 0x00 || (uint64_be(byte_length(field)) || field_bytes)*)`.
  - `canonical_required_receipt_digests` is serialized with `IdempotencyStore._jcs_canonicalize` (ordered JSON array, `separators=(",", ":")`, UTF-8, preserving fixed-role ordering):
    - `T12-P-T1X`: `[expiry_receipt_digest]`
    - `T12-P-T1E`: `[expiry_receipt_digest, proposal_creation_receipt_digest]`
- **`ClientRequestToken`:**
  ```text
  ClientRequestToken = hex(H("iam03b-txn-v1", variant_id, finalization_id, txn_payload_digest, canonical_expected_version_map))[:32]
  ```
  - `variant_id`: `"T12-P-T1X"` or `"T12-P-T1E"`.
  - `txn_payload_digest`: canonical `T12-P` `TransactWriteItems` request payload digest (**distinct** from `expiry_receipt_digest` and `proposal_creation_receipt_digest`).
  - `canonical_expected_version_map`: `IdempotencyStore._jcs_canonicalize({"AUDIT_KEY_TRUST":<TKV_EXP>,"EXPIRY":<EV_pre>,"PROPOSAL":<PV_pre>})`. Actual values must come from persisted pre-transaction state.
- **Locally Generated Verification Fixtures *(not existing project test vectors; `proposal_id="prop-001"`, `expiry_id="exp-001"`, `PV_pre=2`, `EV_pre=1`, `TKV_EXP=1`, `exp_d="e"*64`, `create_d="c"*64`, `txn_payload_digest="a"*64`, version map `{"AUDIT_KEY_TRUST":1,"EXPIRY":1,"PROPOSAL":2}`)*:**
  - **`T12-P-T1X`:** `finalization_id = 52aeeac2f1f735f527d934460c4d0d7ec3607ff47758ee489c7f1a3a22773c5a`, `ClientRequestToken = 83ee2da9e777054321b0c2f71805401e`
  - **`T12-P-T1E`:** `finalization_id = 063992432cbe0772c32a66d675edb98c0cbeaae82038770b57e26bfe06130635`, `ClientRequestToken = 02be0451d014cdb35090049023f01252`

#### Ordered `TransactWriteItems` Actions (All `(PK, SK)` Targets Distinct)

1. **A1 (`Update` `PK="PROPOSAL#<proposal_id>"`, `SK="STATE"` — both variants):**
   - **Cond (`T12-P-T1X`):** `#st = :peap AND #sv = :pv_pre AND #pid = :pid AND #eid = :eid AND #blk_gen = :gen AND #ctx = :ctx_d` (`:peap = {"S":"PROPOSAL_EXPIRED_AUDIT_PENDING"}`).
   - **Cond (`T12-P-T1E`):** `#st = :eap AND #sv = :pv_pre AND #pid = :pid AND #eid = :eid AND #blk_gen = :gen AND #ctx = :ctx_d` (`:eap = {"S":"EXPIRY_AUDIT_PENDING"}`).
   - **Upd:** `SET #st = :expd, #sv = #sv + :one, #fid = :fid, #erid = :exp_aid, #erd = :exp_rcpt_d` (`:expd = {"S":"EXPIRED"}`, `PV_pre` → `PV_pre + 1`).
2. **A2 (`Update` `PK="EXPIRY#<expiry_id>"`, `SK="STATE"` — both variants):**
   - **Cond:** `#st = :pend AND #sv = :ev_pre AND #pid = :pid AND #gen = :gen AND #ctx = :ctx_d` (`:pend = {"S":"PENDING"}`).
   - **Upd:** `SET #st = :aud_conf, #sv = #sv + :one, #fid = :fid, #erid = :exp_aid, #erd = :exp_rcpt_d` (`:aud_conf = {"S":"AUDIT_CONFIRMED"}`, `EV_pre` → `EV_pre + 1`).
3. **A3 (`ConditionCheck` `PK="AUDIT_RECEIPT#<expiry_audit_id>"`, `SK="VERIFIED"` — both variants):**
   - **Cond:** `#st = :ver AND #sch = :sch AND #aid = :exp_aid AND #et = :exp_et AND #oid = :eid AND #pd = :exp_pd AND #rcptd = :exp_rcpt_d AND #vp = :vp AND #skid = :exp_skid AND #skv = :exp_skv AND #srv = :srv_exp AND #pid = :pid AND #gen = :gen AND #ctx = :ctx_d` (`:exp_et = {"S":"ProposalExpiryIntentReserved"}`, `:vp = {"S":"SIGNED_MANIFEST_V1"}`).
4. **A4 (`ConditionCheck` `PK="AUDIT_RECEIPT#<proposal_creation_audit_id>"`, `SK="VERIFIED"` — `T12-P-T1E` only; omitted on `T12-P-T1X`):**
   - **Cond:** `#st = :ver AND #sch = :sch AND #aid = :create_aid AND #et = :create_et AND #oid = :pid AND #pd = :create_pd AND #rcptd = :create_rcpt_d AND #vp = :vp AND #srv = :srv_create AND #pid = :pid AND #gen = :gen AND #ctx = :ctx_d` (`:create_et = {"S":"ProposalCreated"}`).
5. **A5 (`ConditionCheck` `PK="TRUST#AUDIT_KEY#<exp_skid>#<exp_skv>"`, `SK="CONTROL"` — both variants):**
   - **Cond:** `#st = :active AND #sv = :tkv_exp` (`{"#st":"status","#sv":"state_version"}`; `{":active":{"S":"ACTIVE"},":tkv_exp":{"N":"<TKV_EXP>"}}`).

#### Races, Fail-Closed Hold & Lost-Response Recovery
- **Races:** `T12-P` is disjoint from `T1F`, `T1X`, `T1E`, `T2`, `T4`, `T5`, `T8E`, `T8N`, and `T11-V1`. `T12-P` serializes with `TQ` on `A5` (`TRUST#AUDIT_KEY#<exp_skid>#<exp_skv>/CONTROL`).
- **Fail-closed hold (`TQ` wins first):** If the expiry key is quarantined before `T12-P`, `T12-P` fails closed on `A5`, leaving `Proposal` in `PROPOSAL_EXPIRED_AUDIT_PENDING`/`EXPIRY_AUDIT_PENDING` and `Reservation` in `EXPIRY_AUDIT_PENDING`. This operational hold does **not** resolve **B7** (`B7` recovery/abort remains **OPEN**).
- **Lost-response recovery:** Strongly read `PROPOSAL#<proposal_id>/STATE`, `EXPIRY#<expiry_id>/STATE`, and the required `AuditReceipt`(s). Recover success if `Proposal = EXPIRED` and `ExpiryIntent = AUDIT_CONFIRMED` with matching `finalization_id`, `expiry_receipt_id`, and `expiry_receipt_digest`. Retry with identical `ClientRequestToken` only if `PV_pre`/`EV_pre` remain intact and `A5` is `ACTIVE`.

---

### 4.6 T12-A — Approval Expiry Finalization Contract (7 Actions)

Per [IAM-03B-v1.7.1.md §8 `T12-A` (L588)](IAM-03B-v1.7.1.md#L588) and the Phase 6A/6B approved design decisions (D1: 7 actions with expiry-signing-key-only `TrustControl`; D2: `approval-expiry-finalize-v1` with JSON integer `canonical_pre_versions`; D3: proposed `Decision`/`ExpiryIntent` schema fields), `T12-A` finalizes `Proposal` (`APPROVAL_EXPIRED_AUDIT_PENDING` → `EXPIRED`), `Decision` (`APPROVAL_EXPIRED_AUDIT_PENDING` → `APPROVAL_EXPIRED`, preserving `decision = "APPROVE"`), and `ExpiryIntent` (`PENDING` → `AUDIT_CONFIRMED`). `Reservation` is **not** modified by `T12-A` (it remains `APPROVAL_EXPIRY_AUDIT_PENDING` for `T11-V2` and `T12-R-V2`).

#### D1 TrustControl & Action Count
- **7 distinct actions:** `v1.7.1`'s 6 actions + A7 `ConditionCheck TRUST#AUDIT_KEY#<exp_skid>#<exp_skv>/CONTROL` (`status = "ACTIVE"`, `state_version = :tkv_exp`) for the **expiry receipt signing key only**. Do **not** add a second `TrustControl` check for the approval-intent receipt signing key.
- If `TQ` quarantines the expiry key before `T12-A`, `T12-A` fails closed on A7 (`B7` recovery/abort remains **OPEN**).

#### D2 Finalization Identity & `ClientRequestToken`
- **`finalization_id`:**
  ```text
  finalization_id = hex(H("approval-expiry-finalize-v1", proposal_id, decision_id, expiry_id, canonical_required_receipt_digests, canonical_pre_versions))
  ```
  - `canonical_required_receipt_digests`: `IdempotencyStore._jcs_canonicalize([approval_receipt_digest, expiry_receipt_digest])` (fixed role order: approval receipt digest first, expiry receipt digest second).
  - `canonical_pre_versions`: `IdempotencyStore._jcs_canonicalize({"DECISION": DV_pre, "EXPIRY": EV_pre, "PROPOSAL": PV_pre})`. Canonical version values **must** be JSON integers, not strings.
- **`ClientRequestToken`:**
  ```text
  ClientRequestToken = hex(H("iam03b-txn-v1", "T12-A", finalization_id, txn_payload_digest, canonical_expected_version_map))[:32]
  ```
  - `txn_payload_digest`: canonical `T12-A` `TransactWriteItems` request payload digest (**distinct** from receipt digests and `finalization_id`).
  - `canonical_expected_version_map`: `IdempotencyStore._jcs_canonicalize({"AUDIT_KEY_TRUST": <TKV_EXP>, "DECISION": <DV_pre>, "EXPIRY": <EV_pre>, "PROPOSAL": <PV_pre>})`. Actual values must be loaded from persisted pre-transaction state.
- **Locally Generated Verification Fixture *(not an existing project test vector; `proposal_id="prop-001"`, `decision_id="dec-001"`, `expiry_id="exp-001"`, `approval_receipt_digest="b"*64`, `expiry_receipt_digest="e"*64`, `PV_pre=2`, `DV_pre=2`, `EV_pre=1`, `TKV_EXP=1`, `txn_payload_digest="a"*64`)*:**
  - Verified canonical receipt array: `["bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"]`
  - Verified canonical pre-version map: `{"DECISION":2,"EXPIRY":1,"PROPOSAL":2}`
  - `finalization_id = 66180269e3f1442e4942b8f4f8982e19e48d0d57af40e49872e75656e4e09a01`
  - `ClientRequestToken = 6b3bbf728cc78899ac90982cc7523c2d`

#### Ordered `TransactWriteItems` Actions (All 7 `(PK, SK)` Targets Distinct)

1. **A1 (`Update` `PK="PROPOSAL#<proposal_id>"`, `SK="STATE"`):**
   - **Cond:** `#st = :aeap AND #sv = :pv_pre AND #pid = :pid AND #intent_id = :did AND #eid = :eid AND #blk_gen = :gen AND #ctx = :ctx_d AND #ddl = :ddl AND :now_lower >= #ddl` (`:aeap = {"S":"APPROVAL_EXPIRED_AUDIT_PENDING"}`).
   - **Upd:** `SET #st = :expd, #sv = #sv + :one, #fid = :fid, #erid = :exp_aid, #erd = :exp_rcpt_d` (`:expd = {"S":"EXPIRED"}`, `PV_pre` → `PV_pre + 1`).
2. **A2 (`Update` `PK="DECISION#<decision_id>"`, `SK="STATE"`):**
   - **Cond:** `#st = :aeap AND #sv = :dv_pre AND #dec = :adec AND #did = :did AND #pid = :pid AND #gen = :gen AND #ctx = :ctx_d AND #eid = :eid` (`:adec = {"S":"APPROVE"}`).
   - **Upd:** `SET #st = :app_expd, #sv = #sv + :one, #fid = :fid, #erid = :exp_aid, #erd = :exp_rcpt_d` (`:app_expd = {"S":"APPROVAL_EXPIRED"}`, `DV_pre` → `DV_pre + 1`).
3. **A3 (`Update` `PK="EXPIRY#<expiry_id>"`, `SK="STATE"`):**
   - **Cond:** `#st = :pend AND #sv = :ev_pre AND #pid = :pid AND #did = :did AND #gen = :gen AND #ctx = :ctx_d` (`:pend = {"S":"PENDING"}`).
   - **Upd:** `SET #st = :aud_conf, #sv = #sv + :one, #fid = :fid, #erid = :exp_aid, #erd = :exp_rcpt_d` (`:aud_conf = {"S":"AUDIT_CONFIRMED"}`, `EV_pre` → `EV_pre + 1`).
4. **A4 (`ConditionCheck` `PK="AUDIT_RECEIPT#<approval_audit_id>"`, `SK="VERIFIED"`):**
   - **Cond:** `#st = :ver AND #sch = :sch AND #aid = :app_aid AND #et = :app_et AND #oid = :did AND #pd = :app_pd AND #rcptd = :app_rcpt_d AND #vp = :vp AND #srv = :srv_app AND #pid = :pid AND #did = :did AND #gen = :gen AND #ctx = :ctx_d` (`:app_et = {"S":"ApprovalIntentReserved"}`, `:vp = {"S":"SIGNED_MANIFEST_V1"}`).
5. **A5 (`ConditionCheck` `PK="AUDIT_RECEIPT#<expiry_audit_id>"`, `SK="VERIFIED"`):**
   - **Cond:** `#st = :ver AND #sch = :sch AND #aid = :exp_aid AND #et = :exp_et AND #oid = :eid AND #pd = :exp_pd AND #rcptd = :exp_rcpt_d AND #vp = :vp AND #skid = :exp_skid AND #skv = :exp_skv AND #srv = :srv_exp AND #pid = :pid AND #did = :did AND #gen = :gen AND #ctx = :ctx_d` (`:exp_et = {"S":"ApprovalExpired"}`).
6. **A6 (`ConditionCheck` `PK="GRANT#<grant_id>"`, `SK="STATE"`):**
   - **Cond:** `attribute_not_exists(PK)` (`grant_id = hex(H("iam03b-grant-v1", proposal_id, decision_id, decimal(generation), context_digest))` per [IAM-03B L394](IAM-03B-v1.7.1.md#L394)).
7. **A7 (`ConditionCheck` `PK="TRUST#AUDIT_KEY#<exp_skid>#<exp_skv>"`, `SK="CONTROL"`):**
   - **Cond:** `#st = :active AND #sv = :tkv_exp` (`{"#st":"status","#sv":"state_version"}`; `{":active":{"S":"ACTIVE"},":tkv_exp":{"N":"<TKV_EXP>"}}`).

#### Recovery, Concurrency & Idempotency
- **`T3`/`T3X` & `TQ` races:** `T3` and `T3X` already arbitrated `APPROVAL_AUDIT_PENDING` before `T12-A`; `T12-A` is disjoint from `T3`/`T3X` and serializes with `TQ` on A7 (`TRUST#AUDIT_KEY#<exp_skid>#<exp_skv>/CONTROL`). Any `Grant` found at A6 fails closed as an integrity incident.
- **Lost-response recovery & retries:** Strongly read `PROPOSAL#<pid>/STATE`, `DECISION#<did>/STATE`, `EXPIRY#<eid>/STATE`, `GRANT#<grant_id>/STATE`, and both receipts. Recover success only if `Proposal = EXPIRED`, `Decision = APPROVAL_EXPIRED`, and `ExpiryIntent = AUDIT_CONFIRMED` all contain the matching `finalization_id` and `Grant` remains absent. Retry with the same `ClientRequestToken` only when `PV_pre`/`DV_pre`/`EV_pre` remain intact, `Grant` is absent, and A7 is `ACTIVE`.

---

### 4.7 B7 Alternative C — Emergency Quarantine-Release Contract (`T11Q` → `T12-RQ` → `T8N-Q`)

When `TQ`/`TQF` quarantines the release signing key (`<rel_skid>#<rel_skv>`) while `Reservation` is in `RELEASE_AUDIT_PENDING` (`RV_pend`), `T12-R` fails closed. **B7 Alternative C** provides an independently Witness-authorized emergency recovery workflow (`T11Q` → `T12-RQ` → `T8N-Q`) in a separate emergency audit trust domain without ever reactivating the quarantined key ([IAM-03B §16.8 L1215](IAM-03B-v1.7.1.md#L1215)).

#### Approved Architecture & Witness/Gateway Trust Boundary (Approach B)
- **Emergency event literal:** `"QuarantineReleaseRequested"` (used across `T11Q` `AuditOutbox`, `T12-RQ` `AuditReceipt`, `QuarantineRelease`, and `T8N-Q`).
- **Original key prerequisite:** `T11Q` requires `TRUST#AUDIT_KEY#<rel_skid>#<rel_skv>/CONTROL` in terminal `QUARANTINED` state (post-`TQF`) and `TRUST_INCIDENT#<quarantine_id>/STATE` in `AUDIT_CONFIRMED`.
- **Witness KMS & Role Separation:** Witness uses asymmetric AWS KMS `ECC_NIST_P256` (`ECDSA_SHA_256`) signing, separate from ordinary and emergency `AuditReceipt` signing keys. Witness role holds `kms:Sign` + read-only DynamoDB (`GetItem` only, zero writes).
- **Restricted-Schema Gateways (Approach B):** Operation-specific Gateway roles (`T11Q` Gateway, `T12-RQ` Gateway) hold `kms:Verify` (no `kms:Sign`) + `TransactWriteItems`-scoped DynamoDB permissions (`dynamodb:EnclosingOperation`, `dynamodb:LeadingKeys`, `aws:SourceVpce`, SCPs). Gateways **never** accept caller-supplied DynamoDB expressions; they strongly read authoritative state, deterministically reconstruct the fixed-schema `TransactWriteItems` request, verify `sha256(reconstructed_spec) == signed_auth.txn_payload_digest`, verify `now_upper < signed_auth.expires_at`, and atomically consume `WITNESS_NONCE#<request_nonce>/CONSUMED`. *(Residual Tier-0 risk: Gateway IAM credential compromise remains mitigated by VPC/SCP isolation and CloudTrail/Witness-log reconciliation, as DynamoDB does not verify KMS signatures server-side.)*

#### Deterministic Identifiers & `ClientRequestToken`
- **`qrid`:** `hex(H("quarantine-release-v1", canonical_bucket_key, old_pid, decimal(old_gen), old_own_h, old_ctx_d, old_raid, quarantine_id))`
- **`qrpd`:** `sha256(_jcs_canonicalize(emergency_release_payload).encode("utf-8")).hexdigest()`
- **`qraid`:** `hex(H("iam03b-audit-v1", "QuarantineReleaseRequested", qrid, "1", qrpd))`
- **`qfid`:** `hex(H("quarantine-release-finalize-v1", qrid, qraid, decimal(RV_qpend)))`
- **`T11Q` / `T12-RQ` `ClientRequestToken`:** `hex(H("iam03b-txn-v1", variant_id, operation_id, txn_payload_digest, canonical_expected_version_map))[:32]` (`operation_id = qrid` for `T11Q`, `qfid` for `T12-RQ`).

#### Enumerated Action Inventories (`V1`–`V6`, All `(PK, SK)` Targets Distinct)
- **`T11Q` Common (`7` actions):** (1) `Update RESERVATION#<canonical_bucket_key>/LOCK` (`RELEASE_AUDIT_PENDING` `RV_pend` → `QUARANTINE_RELEASE_AUDIT_PENDING` `RV_pend + 1`, binding `qrid`/`qraid`/`qrpd`); (2) `ConditionCheck TRUST#AUDIT_KEY#<rel_skid>#<rel_skv>/CONTROL` (`QUARANTINED`, `TKV_REL_QUAR`); (3) `ConditionCheck TRUST_INCIDENT#<quarantine_id>/STATE` (`AUDIT_CONFIRMED`); (4) `ConditionCheck TRUST_POLICY#<policy_version>`; (5) `Put QUARANTINE_RELEASE#<qrid>/STATE` (`attribute_not_exists(PK)`, `PENDING`, `state_version = 1`); (6) `Put AUDIT#<qraid>/OUTBOX` (`attribute_not_exists(PK)`, `"QuarantineReleaseRequested"`); (7) `Put WITNESS_NONCE#<request_nonce>/CONSUMED` (`attribute_not_exists(PK)`).
  - **Plus path-specific terminal authority checks:** `V1` (`+3`: `Proposal` `EXPIRED` + `attribute_not_exists(decision_intent_id)`, `ExpiryIntent`, `Expiry AuditReceipt`) = **`10`**; `V2` (`+4`: `Proposal`, `Decision`, `ExpiryIntent`, `Expiry AuditReceipt`) = **`11`**; `V3` (`+3`: `Proposal` `REJECTED`, `Decision` `REJECTED`, `T4 AuditReceipt`) = **`10`**; `V4` (`+5`: `Proposal`, `Decision`, `Grant` `EXPIRED`, `ExpiryIntent`, `Grant-Expiry Receipt`) = **`12`**; `V5` (`+5`: `Proposal`, `Decision`, `Grant` `REVOKED`, `RevocationIntent`, `GrantRevoked Receipt`, `GrantIssued` excluded) = **`12`**; `V6` (`+5`: `Proposal`, `Decision`, `Grant` `CONSUMED`, `Execution` terminal, `Execution Receipt`) = **`12`**.
- **`T12-RQ` Common (`5` actions):** (1) `Update RESERVATION#<canonical_bucket_key>/LOCK` (`QUARANTINE_RELEASE_AUDIT_PENDING` `RV_qpend` → `RELEASED` `RV_qpend + 1`, setting `qrid`/`qraid`/`qrpd`/`qrcpt_d`/`qfid`); (2) `Update QUARANTINE_RELEASE#<qrid>/STATE` (`PENDING` `1` → `AUDIT_CONFIRMED` `2`); (3) `ConditionCheck AUDIT_RECEIPT#<qraid>/VERIFIED` (`VERIFIED`, `SIGNED_MANIFEST_V1`, `"QuarantineReleaseRequested"`, `object_id = qrid`, `emg_skid`, `emg_skv`); (4) `ConditionCheck TRUST#AUDIT_KEY#<emg_skid>#<emg_skv>/CONTROL` (`ACTIVE`, `TKV_EMG`); (5) `Put WITNESS_NONCE#<request_nonce>/CONSUMED` (`attribute_not_exists(PK)`).
  - **Plus same path-specific terminal authority checks:** `V1 =` **`8`**, `V2 =` **`9`**, `V3 =` **`8`**, `V4 =` **`10`**, `V5 =` **`10`**, `V6 =` **`10`**.
- **`T8N-Q` (`V1 = 10`, `V2–V6 = 13`, ordinary `T8N-V1..V6` unchanged):** Identical to `T8N` (§4.4, including `Put EXEC_ID#<new_execution_id>/RESERVE`, Option D `Proposal` fields, and `"ProposalCreated"` outbox) except:
  - **A1 `ConditionExpression`:** Checks `#st = :released AND #sv = :rv_qrel AND #pid = :old_pid AND #gen = :old_gen AND #own = :old_own_h AND #ctx = :old_ctx_d AND #qrid = :qrid AND #qraid = :qraid AND #qrpd = :qrpd AND #qrcptd = :qrcpt_d AND #qfid = :qfid` (binding both `quarantine_release_receipt_digest` and `quarantine_release_finalization_id` from the committed `T12-RQ` state, with `:qrcpt_d = {"S":"<quarantine_release_receipt_digest>"}` and `:qfid = {"S":"<quarantine_release_finalization_id>"}` in `ExpressionAttributeValues`).
  - **A1 `UpdateExpression` & `ExpressionAttributeNames`:** `REMOVE`s all **17** prior-generation fields (`#old_rv, #trid, #eid, #gid, #xid, #revid, #rid, #raid, #rpd, #rrid, #rrd, #fid, #qrid, #qraid, #qrpd, #qrcptd, #qfid`, adding `"#qrid":"quarantine_release_id","#qraid":"quarantine_release_audit_id","#qrpd":"quarantine_release_payload_digest","#qrcptd":"quarantine_release_receipt_digest","#qfid":"quarantine_release_finalization_id"` to the `T8N` A1 `ExpressionAttributeNames` map for 24 total aliases).
  - **A2 & `A2-Trust`:** A2 checks `AUDIT_RECEIPT#<qraid>/VERIFIED` (`"QuarantineReleaseRequested"`, `object_id = qrid`, `emg_skid`, `emg_skv`), and `A2-Trust` checks `TRUST#AUDIT_KEY#<emg_skid>#<emg_skv>/CONTROL` (`ACTIVE`, `TKV_EMG`).

#### Races & Lost-Response Recovery
- `T11Q` and `T12-R` are mutually exclusive on `Reservation` (`RV_pend`) and `TrustControl` (`QUARANTINED` vs. `ACTIVE`). `T12-RQ` serializes with `TQ` on the emergency key's `TrustControl`. For `T11Q` and `T12-RQ` lost-response recovery, strongly read `Reservation`, `QuarantineRelease`, `WITNESS_NONCE`, `TrustControl`, `TrustIncident`, and `AuditOutbox`/`AuditReceipt`.
- **Lost-response recovery (`T8N-Q-V1`–`T8N-Q-V6`):** Strongly read (`ConsistentRead=True`) `Reservation`, `Event`, `EventIdempotency`, `PROPOSAL#<new_pid>/STATE` (`A10`), `EXEC_ID#<new_execution_id>/RESERVE` (`A10-Exec`), `AUDIT#<new_proposal_aid>/OUTBOX` (`A11`), `AUDIT_RECEIPT#<new_proposal_aid>/VERIFIED`, `QuarantineRelease`, `AUDIT_RECEIPT#<qraid>/VERIFIED` (`A2`), `TRUST#AUDIT_KEY#<emg_skid>#<emg_skv>/CONTROL` (`A2-Trust`), and variant `ConditionCheck` targets (`A3`–`A7`):
  - **Committed:** `Reservation` is `HELD` (`proposal_id = new_pid`, `generation = old_gen + 1`, `owner_token_hash = new_own_h`, `context_digest = new_ctx_d`, `deadline = new_ddl`, `state_version = RV_qrel + 1`, all 17 prior-generation fields removed); `QuarantineRelease` (`QUARANTINE_RELEASE#<qrid>/STATE`) is `AUDIT_CONFIRMED` (`state_version = 2`) and authoritatively establishes the five removed `Reservation` quarantine-release bindings (`quarantine_release_id = qrid`, `quarantine_release_audit_id = qraid`, `quarantine_release_payload_digest = qrpd`, `quarantine_release_receipt_digest = qrcpt_d`, and `finalization_id = qfid` — matching `Reservation.quarantine_release_finalization_id` prior to `T8N-Q` `REMOVE`, alongside `old_proposal_id = old_pid` and `old_generation = old_gen`), while `AUDIT_RECEIPT#<qraid>/VERIFIED` (`VERIFIED`, `"QuarantineReleaseRequested"`, `object_id = qrid`, `payload_digest = qrpd`, `receipt_digest = qrcpt_d`, `proposal_id = old_pid`, `generation = old_gen`, `context_digest = old_ctx_d`) independently corroborates the release receipt; `Event` (`proposal_id = new_pid`, `proposal_sequence = old_seq + 1`, `EV + 1`, `ev_d`, `attempt_id`, `exp_ep`) and `EventIdempotency` (`proposal_id = new_pid`, `proposal_sequence = old_seq + 1`, `IV + 1`, `ev_d`, `attempt_id`) match; and `PROPOSAL#<new_pid>/STATE`, `EXEC_ID#<new_execution_id>/RESERVE`, and `AUDIT#<new_proposal_aid>/OUTBOX` / `AUDIT_RECEIPT#<new_proposal_aid>/VERIFIED` satisfy the exact committed-record identity, `AuditOutbox` lifecycle (`PENDING` `SV=1`, `DELIVERED` unarchived `SV=1`, `DELIVERED` archived `SV=2`), and deletion-aware `AuditReceipt` fallback (`schema = "iam03b-audit-receipt-v1"`, `schema_version = "iam03b-v1"`, `status = "VERIFIED"`, `verification_result = "VERIFIED"`, `verification_profile = "SIGNED_MANIFEST_V1"`, `audit_id = new_proposal_aid`, `event_type = "ProposalCreated"`, `object_id = new_pid`, `payload_digest = new_prop_pd`, `proposal_id = new_pid`, `generation = old_gen + 1`, `context_digest = new_ctx_d`, `decision_id = null`, `authenticated_subject_ref = null`, WORM sink/signature/verifier attributes, and `§4.2` 26-field `receipt_digest` recomputation) defined in `§4.4`. Any mismatched receipt, `QuarantineRelease` mismatch, failed `receipt_digest` recomputation, contradictory `AuditOutbox`, or missing evidence **fails closed**.
  - **Retryable (Uncommitted):** Retry with identical `ClientRequestToken`, `new_proposal_id`, `new_execution_id`, `new_context_digest`, `workflow_execution_arn`, `new_proposal_audit_id`, and `canonical_txn_spec` **only** if `Reservation` remains `RELEASED` (`RV_qrel`, `old_gen`, `old_pid`, `old_own_h`, `old_ctx_d`, `qrid`, `qraid`, `qrpd`, `qrcpt_d`, `qfid` matching the `T12-RQ`-committed `QuarantineRelease` state), `Event` (`EV`, `old_seq`, `ev_d`, `attempt_id`, `exp_ep`) and `EventIdempotency` (`IV`, `old_seq`, `ev_d`, `attempt_id`) match pre-versions, `A2` (`AUDIT_RECEIPT#<qraid>/VERIFIED`, `"QuarantineReleaseRequested"`, `object_id = qrid`, `emg_skid`, `emg_skv`) is `VERIFIED`, `A2-Trust` (`TRUST#AUDIT_KEY#<emg_skid>#<emg_skv>/CONTROL`) is `ACTIVE` at `TKV_EMG`, `A10`, `A10-Exec`, `A11`, **and** `AUDIT_RECEIPT#<new_proposal_aid>/VERIFIED` are **all absent**, and the exact `T8N-V1`–`T8N-V6` variant matrix preconditions (`§4.4`) hold for `T8N-Q-V1`–`T8N-Q-V6`.
  - **Collision (Fail-Closed):** Any of `A10`, `A10-Exec`, `A11`, or `AUDIT_RECEIPT#<new_proposal_aid>/VERIFIED` exists while pre-state remains, or `EXEC_ID` mismatches → fail closed as an integrity/collision incident (never overwrite `EXEC_ID` or reuse `new_execution_id`).
  - **Mixed-State / Stale (Fail-Closed):** Any pre-version (`RV_qrel`, `EV`, `IV`, `TKV_EMG`), `qrcpt_d`/`qfid` mismatch against `T12-RQ`, `lease_epoch`, `TrustControl`, emergency `AuditReceipt`, or `T8N-Q-V1`–`T8N-Q-V6` `ConditionCheck` mismatch → fail closed (never reuse the old `ClientRequestToken`).

---

### 4.8 `T1`, `T3`, `T3F`, and `T6` Complete Action Matrices & Recovery Contracts

#### A. `T1` — Initial Proposal Creation (6 Actions, Initial-Only)
- **Operation ID & Token:** `operation_id = proposal_id`; `canonical_expected_version_map = {"EVENT":<EV>,"EVENT_IDEM":<IV>}`; `ClientRequestToken = hex(H("iam03b-txn-v1", "T1", proposal_id, txn_payload_digest, canonical_expected_version_map))[:32]`. *(Per [ADR-2A5-001](PHASE-2A.5-ARCHITECTURE-OWNER-DECISION-RECORD.md), `T1` remains **6 actions**; the 7-action `ATTEST_NONCE#<jti>/CONSUMED` proposal is **rejected** for the current baseline.)*
- **Identity & Context Bindings:** Trusted `ProposalAuthorizationProvider` issues `workflow_execution_arn` (trusted orchestration ARN) and CSPRNG UUIDv4 `execution_id`; both are persisted on `Proposal` and bound inside RFC 8785 JCS `context_canonical_json` (`schema = "iam03b-proposal-context-v1"`) with `context_digest = hex(SHA-256("iam03b-context-v1\0" || canonical_context_bytes))`.

| # | Op | Physical `PK` / `SK` | Pre-State | `ConditionExpression` | `UpdateExpression` / `Put` Item & Ver |
|---|---|---|---|---|---|
| **1** | `Update` | `EVENT#<scoped_event_key>` / `STATE` | `IN_PROGRESS` (`EV`, `pseq=0`) | `#ek = :ek AND #st = :in_prog AND #sv = :ev AND #own = :tok_h AND #lep = :lep AND #lexp > :now_u AND #oed = :oed AND #att = :att_id AND #pseq = :zero` | `SET #pid = :pid, #pseq = :one, #sv = #sv + :one` (`EV` → `EV+1`) |
| **2** | `ConditionCheck` | `EVENT_IDEM#<scoped_event_key>` / `INTAKE` | Intake (`IV`, `pseq=0`) | `#ek = :ek AND #oed = :oed AND #cv = :canon_ver AND #att = :att_id AND #pseq = :zero AND #sv = :iv AND attribute_not_exists(#pid)` | *(Read-only check)* |
| **3** | `Put` | `PROPOSAL#<proposal_id>` / `STATE` | Absent | `attribute_not_exists(PK)` | `proposal_id` (`S`), `event_id` (`S`), `workflow_execution_arn` (`S`), `execution_id` (`S`, UUIDv4), `bucket_name` (`S`), `bucket_arn` (`S`), `account` (`S`), `region` (`S`), `action` (`S`), `context_canonical_json` (`S`), `context_digest` (`S`), `original_event_digest` (`S`), `decision_deadline` (`N`), `bucket_lock_generation` (`N`: `1`), `status` (`S`: `"PROPOSAL_AUDIT_PENDING"`), `state_version` (`N`: `1`) |
| **4** | `Put` | `RESERVATION#<canonical_bucket_key>` / `LOCK` | Absent | `attribute_not_exists(PK)` | `proposal_id` (`S`), `generation` (`N`: `1`), `owner_token_hash` (`S`), `context_digest` (`S`), `deadline` (`N`), `status` (`S`: `"HELD"`), `state_version` (`N`: `1`) |
| **5** | `Put` | `AUDIT#<proposal_creation_audit_id>` / `OUTBOX` | Absent | `attribute_not_exists(PK)` | `audit_id` (`S`), `event_type` (`S`: `"ProposalCreated"`), `object_id` (`S`: `<proposal_id>`), `state_version` (`N`: `1`), `payload_digest` (`S`), `canonical_payload` (`S`), `delivery_state` (`S`: `"PENDING"`) |
| **6** | `Put` | `EXEC_ID#<execution_id>` / `RESERVE` | Absent | `attribute_not_exists(PK)` | `execution_id` (`S`, UUIDv4), `proposal_id` (`S`), `workflow_execution_arn` (`S`), `event_id` (`S`), `bucket_name` (`S`), `bucket_lock_generation` (`N`: `1`), `context_digest` (`S`), `status` (`S`: `"RESERVED"`), immutable (no TTL) |

- **Lost-Response Recovery (`T1`):** Strongly read all 6 items. Recover committed `T1` only if all 6 match `proposal_id`, `execution_id`, `workflow_execution_arn`, and `context_digest`. Retry with identical `ClientRequestToken` only if `EVENT`/`EVENT_IDEM` pre-versions remain and all 4 `Put` keys are absent. Any mixed state or `EXEC_ID` collision fails closed as an integrity incident.

#### B. `T3` — Approval Confirmation & Grant Creation (9 Actions)
- **Operation ID & Token:** `operation_id = grant_id` (`hex(H("iam03b-grant-v1", proposal_id, decision_id, decimal(generation), context_digest))`); `canonical_expected_version_map = {"AUDIT_KEY_TRUST":<TKV_KEY>,"DECISION":<DV>,"ISSUER_TRUST":<TKV_ISS>,"PROPOSAL":<PV>,"RESERVATION":<RV>}`; `ClientRequestToken = hex(H("iam03b-txn-v1", "T3", grant_id, txn_payload_digest, canonical_expected_version_map))[:32]`.

| # | Op | Physical `PK` / `SK` | Pre-State | `ConditionExpression` | `UpdateExpression` / `Put` Item & Ver |
|---|---|---|---|---|---|
| **1** | `Update` | `PROPOSAL#<proposal_id>` / `STATE` | `APPROVAL_AUDIT_PENDING` (`PV`) | `#st = :app_pend AND #sv = :pv AND #pid = :pid AND #did = :did AND #gen = :gen AND #ctx = :ctx_d AND #ddl = :ddl AND :now_u < #ddl` | `SET #st = :appd, #sv = #sv + :one` (`PV` → `PV+1`, `status = "APPROVED"`) |
| **2** | `Update` | `DECISION#<decision_id>` / `STATE` | `APPROVAL_AUDIT_PENDING` (`DV`) | `#st = :app_pend AND #sv = :dv AND #dec = :adec AND #did = :did AND #pid = :pid AND #gen = :gen AND #ctx = :ctx_d AND #sub = :sub AND #pver = :pver AND #gexp = :gexp` | `SET #st = :app_conf, #sv = #sv + :one` (`DV` → `DV+1`, `status = "APPROVAL_CONFIRMED"`) |
| **3** | `Update` | `RESERVATION#<canonical_bucket_key>` / `LOCK` | `HELD` (`RV`) | `#st = :held AND #sv = :rv AND #pid = :pid AND #own = :own_h AND #gen = :gen AND #ctx = :ctx_d` | `SET #st = :app_hold, #gid = :gid, #gexp = :gexp, #sv = #sv + :one` (`RV` → `RV+1`, `status = "APPROVED_HOLD"`) |
| **4** | `Put` | `GRANT#<grant_id>` / `STATE` | Absent | `attribute_not_exists(PK)` | All immutable `Grant` fields (§1.2), `status = "ISSUANCE_AUDIT_PENDING"`, `state_version = 1` (`N`), `grant_consumed = false` (`BOOL`) |
| **5** | `ConditionCheck` | `AUDIT_RECEIPT#<approval_audit_id>` / `VERIFIED` | `VERIFIED` | `#st = :ver AND #vp = :vp AND #aid = :app_aid AND #et = :app_et AND #pd = :app_pd AND #rcptd = :app_rcpt_d AND #did = :did AND #pid = :pid AND #gen = :gen AND #ctx = :ctx_d AND #sub = :sub` (`ApprovalIntentReserved`) | *(Read-only check)* |
| **6** | `ConditionCheck` | `POLICY_VERSION#<policy_version>` / `IMMUTABLE` | Immutable | `#pver = :pver AND #pdig = :pdig AND #max_ttl = :max_ttl` *(concrete TTL config fields remain implementation-stage details)* | *(Read-only check)* |
| **7** | `Put` | `AUDIT#<grant_issued_audit_id>` / `OUTBOX` | Absent | `attribute_not_exists(PK)` | `audit_id` (`S`), `event_type` (`S`: `"GrantIssued"`), `object_id` (`S`: `<grant_id>`), `state_version` (`N`: `1`), `payload_digest` (`S`), `canonical_payload` (`S`), `delivery_state` (`S`: `"PENDING"`) |
| **8** | `ConditionCheck` | `TRUST#ISSUER#<issuer_principal>#<issuer_ver>` / `CONTROL` | `ACTIVE` (`TKV_ISS`) | `#st = :active AND #sv = :tkv_iss` | *(Read-only check)* |
| **9** | `ConditionCheck` | `TRUST#AUDIT_KEY#<gi_skid>#<gi_skv>` / `CONTROL` | `ACTIVE` (`TKV_KEY`) | `#st = :active AND #sv = :tkv_key` | *(Read-only check)* |

#### C. `T3F` — Grant Availability Finalization (8 Actions) & Recovery Contract
- **Operation ID & Token:** `operation_id = grant_id`; `canonical_expected_version_map = {"AUDIT_KEY_TRUST":<TKV_KEY>,"DECISION":<DV_conf>,"GRANT":1,"ISSUER_TRUST":<TKV_ISS>,"PROPOSAL":<PV_app>,"RESERVATION":<RV_hold>}`; `ClientRequestToken = hex(H("iam03b-txn-v1", "T3F", grant_id, txn_payload_digest, canonical_expected_version_map))[:32]`.

| # | Op | Physical `PK` / `SK` | Pre-State | `ConditionExpression` | `UpdateExpression` & Ver |
|---|---|---|---|---|---|
| **1** | `Update` | `GRANT#<grant_id>` / `STATE` | `ISSUANCE_AUDIT_PENDING` (`1`) | `#st = :iss_pend AND #sv = :one AND #gid = :gid AND #pid = :pid AND #did = :did AND #gen = :gen AND #ctx = :ctx_d AND #pver = :pver AND #pdig = :pdig AND #gexp = :gexp AND #iss = :iss AND #skid = :gi_skid AND #skv = :gi_skv AND :now_u < #gexp` | `SET #st = :avail, #sv = #sv + :one, #girid = :gi_aid, #gird = :gi_rcpt_d` (`1` → `2`, `status = "AVAILABLE"`) |
| **2** | `ConditionCheck` | `PROPOSAL#<proposal_id>` / `STATE` | `APPROVED` (`PV_app`) | `#st = :appd AND #sv = :pv_app AND #pid = :pid AND #did = :did AND #gen = :gen AND #ctx = :ctx_d` | *(Read-only check)* |
| **3** | `ConditionCheck` | `DECISION#<decision_id>` / `STATE` | `APPROVAL_CONFIRMED` (`DV_conf`) | `#st = :app_conf AND #sv = :dv_conf AND #did = :did AND #pid = :pid AND #sub = :sub AND #pver = :pver AND #gexp = :gexp` | *(Read-only check)* |
| **4** | `ConditionCheck` | `RESERVATION#<canonical_bucket_key>` / `LOCK` | `APPROVED_HOLD` (`RV_hold`) | `#st = :app_hold AND #sv = :rv_hold AND #pid = :pid AND #gid = :gid AND #own = :own_h AND #gen = :gen AND #ctx = :ctx_d AND #gexp = :gexp` | *(Read-only check)* |
| **5** | `ConditionCheck` | `POLICY_VERSION#<policy_version>` / `IMMUTABLE` | Immutable | `#pver = :pver AND #pdig = :pdig` | *(Read-only check)* |
| **6** | `ConditionCheck` | `AUDIT_RECEIPT#<grant_issued_audit_id>` / `VERIFIED` | `VERIFIED` | `#st = :ver AND #vp = :vp AND #aid = :gi_aid AND #et = :gi_et AND #oid = :gid AND #pd = :gi_pd AND #rcptd = :gi_rcpt_d AND #srv = :srv_gi AND #gid = :gid AND #did = :did AND #pid = :pid AND #gen = :gen AND #ctx = :ctx_d` (`GrantIssued`) | *(Read-only check)* |
| **7** | `ConditionCheck` | `TRUST#ISSUER#<issuer_principal>#<issuer_ver>` / `CONTROL` | `ACTIVE` (`TKV_ISS`) | `#st = :active AND #sv = :tkv_iss` | *(Read-only check)* |
| **8** | `ConditionCheck` | `TRUST#AUDIT_KEY#<gi_skid>#<gi_skv>` / `CONTROL` | `ACTIVE` (`TKV_KEY`) | `#st = :active AND #sv = :tkv_key` | *(Read-only check)* |

- **`T3F` Ambiguous Recovery Contract:** Strongly read `GRANT#<grant_id>/STATE`, `AUDIT_RECEIPT#<grant_issued_audit_id>/VERIFIED`, `TRUST#ISSUER#.../CONTROL`, and `TRUST#AUDIT_KEY#.../CONTROL`:
  - **Committed (including after subsequent `TQ` quarantine or forward progression):** `Grant.status IN {"AVAILABLE","CONSUMED","REVOCATION_AUDIT_PENDING","REVOKED","GRANT_EXPIRY_AUDIT_PENDING","EXPIRED"}` AND `Grant.state_version >= 2` AND `Grant.grant_issued_receipt_id == :gi_aid` AND `Grant.grant_issued_receipt_digest == :gi_rcpt_d` → recover committed `T3F` (a later `TQ` never uncommits `T3F`).
  - **Uncommitted (Retryable):** `Grant.status == "ISSUANCE_AUDIT_PENDING"` (`state_version == 1`), `AuditReceipt` is `VERIFIED`, both `TrustControl`s remain `ACTIVE` at `:tkv_iss`/`:tkv_key`, and `now_upper < grant_expires_at` → retry byte-identical `T3F` with same `ClientRequestToken`.
  - **Uncommitted (Blocked):** `Grant.status == "ISSUANCE_AUDIT_PENDING"` (`state_version == 1`), and either `TrustControl` != `ACTIVE` / version changed (`TQ` won) or `now_upper >= grant_expires_at` → fail closed; no retry.
  - **Partial / Inconsistent:** Any mismatched `grant_issued_receipt_id`/`digest`, missing `Grant`, or advanced `Grant` without verified `AuditReceipt` → fail closed as integrity incident.

#### D. `T6` — Atomic Grant Consumption & Execution Creation (11 Actions) & Recovery Contract
- **Pre-Read Identity Check:** Strongly read `PROPOSAL#<proposal_id>/STATE`, verify `hex(SHA-256("iam03b-context-v1\0" || context_canonical_json)) == context_digest`, parse `context_canonical_json`, and verify `parsed["execution_id"] == Proposal.execution_id` (UUIDv4) and `parsed["workflow_execution_arn"] == Proposal.workflow_execution_arn`.
- **Operation ID & Token:** `operation_id = execution_id`; `canonical_expected_version_map = {"AUDIT_KEY_TRUST":<TKV_KEY>,"GRANT":<GV>,"ISSUER_TRUST":<TKV_ISS>,"PROPOSAL":<PV>,"RESERVATION":<RV>}`; `ClientRequestToken = hex(H("iam03b-txn-v1", "T6", execution_id, txn_payload_digest, canonical_expected_version_map))[:32]`.

| # | Op | Physical `PK` / `SK` | Pre-State | `ConditionExpression` | `UpdateExpression` / `Put` Item & Ver |
|---|---|---|---|---|---|
| **1** | `Update` | `GRANT#<grant_id>` / `STATE` | `AVAILABLE` (`GV`) | `#st = :avail AND #sv = :gv AND #pid = :pid AND #did = :did AND #gen = :gen AND #ctx = :ctx_d AND #pver = :pver AND #gexp > :now_u AND #gc = :false` | `SET #st = :cons, #sv = #sv + :one, #xid = :xid, #wf = :wf_arn, #gc = :true` (`GV` → `GV+1`, `CONSUMED`) |
| **2** | `ConditionCheck` | `PROPOSAL#<proposal_id>` / `STATE` | `APPROVED` (`PV`) | `#st = :appd AND #sv = :pv AND #pid = :pid AND #did = :did AND #gen = :gen AND #ctx = :ctx_d AND #xid = :xid AND #wf = :wf_arn` | *(Read-only check)* |
| **3** | `Update` | `RESERVATION#<canonical_bucket_key>` / `LOCK` | `APPROVED_HOLD` (`RV`) | `#st = :app_hold AND #sv = :rv AND #pid = :pid AND #own = :own_h AND #gen = :gen AND #ctx = :ctx_d AND #ddl = :gexp` | `SET #st = :exec, #sv = #sv + :one, #xid = :xid` (`RV` → `RV+1`, `EXECUTING`) |
| **4** | `Put` | `EXECUTION#<execution_id>` / `STATE` | Absent | `attribute_not_exists(PK)` | `execution_id` (`S`), `workflow_execution_arn` (`S`), `grant_id` (`S`), `proposal_id` (`S`), `decision_id` (`S`), `generation` (`N`), `context_digest` (`S`), `action_digest` (`S`), `status` (`S`: `"CLAIM_AUDIT_PENDING"`), `state_version` (`N`: `1`) |
| **5** | `ConditionCheck` | `AUDIT_RECEIPT#<approval_audit_id>` / `VERIFIED` | `VERIFIED` | `#st = :ver AND #vp = :vp AND #aid = :app_aid AND #et = :app_et AND #pd = :app_pd AND #rcptd = :app_rcpt_d AND #did = :did AND #pid = :pid AND #gen = :gen AND #ctx = :ctx_d` (`ApprovalIntentReserved`) | *(Read-only check)* |
| **6** | `ConditionCheck` | `AUDIT_RECEIPT#<grant_issued_audit_id>` / `VERIFIED` | `VERIFIED` | `#st = :ver AND #vp = :vp AND #aid = :gi_aid AND #et = :gi_et AND #oid = :gid AND #pd = :gi_pd AND #rcptd = :gi_rcpt_d AND #gid = :gid AND #did = :did AND #pid = :pid AND #gen = :gen AND #ctx = :ctx_d` (`GrantIssued`) | *(Read-only check)* |
| **7** | `ConditionCheck` | `POLICY_VERSION#<policy_version>` / `IMMUTABLE` | Immutable | `#pver = :pver AND #pdig = :pdig AND #max_ttl = :max_ttl` | *(Read-only check)* |
| **8** | `Put` | `AUDIT#<claim_audit_id>` / `OUTBOX` | Absent | `attribute_not_exists(PK)` | `audit_id` (`S`), `event_type` (`S`: `"ExecutionClaimed"`), `object_id` (`S`: `<execution_id>`), `state_version` (`N`: `1`), `payload_digest` (`S`), `canonical_payload` (`S`), `delivery_state` (`S`: `"PENDING"`) |
| **9** | `ConditionCheck` | `TRUST#ISSUER#<issuer_principal>#<issuer_ver>` / `CONTROL` | `ACTIVE` (`TKV_ISS`) | `#st = :active AND #sv = :tkv_iss` | *(Read-only check)* |
| **10** | `ConditionCheck` | `TRUST#AUDIT_KEY#<gi_skid>#<gi_skv>` / `CONTROL` | `ACTIVE` (`TKV_KEY`) | `#st = :active AND #sv = :tkv_key` | *(Read-only check)* |
| **11** | `Put` | `TXN_COMMIT#<execution_id>` / `T6` | Absent | `attribute_not_exists(PK)` | `execution_id` (`S`), `workflow_execution_arn` (`S`), `grant_id` (`S`), `proposal_id` (`S`), `decision_id` (`S`), `generation` (`N`), `context_digest` (`S`), `claim_audit_id` (`S`), `client_request_token` (`S`), `txn_payload_digest` (`S`), `checked_issuer_trust_version` (`N`: `<TKV_ISS>`), `checked_audit_key_trust_version` (`N`: `<TKV_KEY>`), `committed_marker` (`BOOL`: `true`), immutable (no TTL) |

- **`T6` Ambiguous Recovery Contract:** Strongly read `TXN_COMMIT#<execution_id>/T6`, `GRANT#<grant_id>/STATE`, `EXECUTION#<execution_id>/STATE`, `RESERVATION#<canonical_bucket_key>/LOCK`, `AUDIT#<claim_audit_id>/OUTBOX`, and both `TrustControl`s:
  - **Committed (including after `Execution` progression, `Reservation` reacquisition, or subsequent `TQ` quarantine):** `TXN_COMMIT#<execution_id>/T6` exists with `committed_marker == true`, matching `grant_id`, `proposal_id`, `workflow_execution_arn`, `context_digest`, `client_request_token`, `txn_payload_digest`, AND `Grant.status == "CONSUMED"` with `Grant.execution_id == :xid` AND `Execution` exists at `EXECUTION#<execution_id>/STATE` → recover committed `T6` (a later `TQ`, `T9`, or `T8N` never invalidates `T6` commitment).
  - **Uncommitted (Retryable):** `TXN_COMMIT`, `Execution`, and `AuditOutbox` are **all absent**, `Grant` is `AVAILABLE` (`GV`), `Proposal` is `APPROVED` (`PV`), `Reservation` is `APPROVED_HOLD` (`RV`), both `TrustControl`s remain `ACTIVE` at `:tkv_iss`/`:tkv_key`, and `now_upper < grant_expires_at` → retry byte-identical `T6` with same `ClientRequestToken`.
  - **Uncommitted (Blocked):** `TXN_COMMIT`, `Execution`, and `AuditOutbox` are **all absent**, and either `TrustControl` != `ACTIVE` / version changed (`TQ` won) or `now_upper >= grant_expires_at` → fail closed; no retry.
  - **Partial / Inconsistent:** Any split state (e.g., `TXN_COMMIT` present without `Grant = CONSUMED`, or `Grant.execution_id != TXN_COMMIT.execution_id`) → fail closed as integrity incident; never reissue `Grant` or mint a new `execution_id`.

- **Unresolved Transaction Details & Phase 2A.5 Boundaries ([ADR-2A5-001..004](PHASE-2A.5-ARCHITECTURE-OWNER-DECISION-RECORD.md)):**
  - Concrete `PolicyVersion` TTL configuration thresholds (`requested_ttl_min`, `requested_ttl_max`, `max_grant_lifetime`, `ttl_calculation_version`) remain implementation-stage parameters.
  - **Attestation TTL (`ADR-2A5-002`):** Initial attestation TTL is **120 seconds** (design baseline subject to latency validation; **not** production-validated). Expired attestations (`now_lower >= exp` or uncertainty overlap) fail closed; refresh preserves `workflow_execution_arn` and proposal identity where applicable.
  - **Clock Uncertainty (`ADR-2A5-003`):** Provisional target is **1 second** (not an established operational guarantee); system fails closed if clock health or bound cannot be established.
  - **Step Functions Execution Role (`ADR-2A5-004`):** Accepted as a **Tier-0 TCB** with explicit residual cross-execution race risk if compromised (event-level serialization prevents duplicate proposals, but does not guarantee the legitimate execution wins a race; no per-execution isolation is claimed against Tier-0 role compromise).

---

### 4.9 `T7`, `T12-G`, `T13`, `T13F`, `TQ`, and `TQF` Action Matrices (`B2B-1` / `B2B-4`)

All transactions below enforce distinct `(PK, SK)` targets per `TransactWriteItems` call ([IAM-03B-v1.7.1.md §15.10, §15.12, §16.3, §16.5, §16.8](IAM-03B-v1.7.1.md#L921-L955)). Each transaction derives `ClientRequestToken` = first 32 lowercase hex chars of `H("iam03b-txn-v1", variant_id, operation_id, txn_payload_digest, canonical_expected_version_map)`. On `TransactionCanceledException` or lost response, workers strongly read (`ConsistentRead=True`) all participating items: if already committed at the expected post-versions, recover idempotently; if any `state_version` advanced or conflicted, fail closed and **never** reuse the old `ClientRequestToken` with a changed `canonical_expected_version_map` or `txn_payload_digest`.

#### A. `T7` — Grant Expiry Intent (9 Actions)
- **Deterministic IDs *(Approved E-01 / E-04)*:**
  - `expiry_id = hex(H("grant-expiry-v1", grant_id, decimal(grant_state_version), decimal(reservation_generation), context_digest, decimal(grant_expires_at)))` *(where `reservation_generation` refers to the existing `Reservation.generation` value; no separate counter is introduced)*.
  - `expiry_audit_id = hex(H("iam03b-audit-v1", "GrantExpiryIntentReserved", expiry_id, "1", expiry_payload_digest))` *(normative `T7` event type: `"GrantExpiryIntentReserved"`)*.
- **`canonical_expected_version_map`:** `{"AUDIT_KEY_TRUST":<TKV_KEY>,"GRANT":<GV>,"ISSUER_TRUST":<TKV_ISS>,"PROPOSAL":<PV>,"RESERVATION":<RV>}`.

| # | Op | Physical `PK` / `SK` | Pre-State & `ConditionExpression` | `UpdateExpression` / `Put` |
|---|---|---|---|---|
| **1** | `Update` | `GRANT#<grant_id>` / `STATE` | `status IN ("ISSUANCE_AUDIT_PENDING","AVAILABLE") AND state_version = :gv AND now_lower >= :gexp` (+ context/proposal/decision/policy/issuer/key bindings) | `SET status = "GRANT_EXPIRY_AUDIT_PENDING", expiry_intent_id = :eid, state_version = :gv + 1` |
| **2** | `ConditionCheck` | `PROPOSAL#<proposal_id>` / `STATE` | `status = "APPROVED" AND state_version = :pv` (+ context/generation/decision) | *(Read-only)* |
| **3** | `Update` | `RESERVATION#<canonical_bucket_key>` / `LOCK` | `status = "APPROVED_HOLD" AND state_version = :rv AND grant_id = :gid` (+ owner/generation/context/expiry) | `SET status = "GRANT_EXPIRY_AUDIT_PENDING", expiry_intent_id = :eid, state_version = :rv + 1` |
| **4** | `ConditionCheck` | `AUDIT_RECEIPT#<approval_audit_id>` / `VERIFIED` | `status = "VERIFIED"` (+ `ApprovalIntentReserved` bindings) | *(Read-only)* |
| **5** | `ConditionCheck` | `AUDIT_RECEIPT#<grant_issued_audit_id>` / `VERIFIED` | `status = "VERIFIED"` (+ `GrantIssued` bindings) | *(Read-only)* |
| **6** | `Put` | `EXPIRY#<expiry_id>` / `STATE` | `attribute_not_exists(PK)` | `status = "PENDING"`, `state_version = 1`, `grant_id`, `proposal_id`, `decision_id`, `payload_digest` |
| **7** | `Put` | `AUDIT#<expiry_audit_id>` / `OUTBOX` | `attribute_not_exists(PK)` | `delivery_state = "PENDING"`, `state_version = 1`, `payload_digest`, `canonical_payload` |
| **8** | `ConditionCheck` | `TRUST#ISSUER#<issuer_principal>#<issuer_ver>` / `CONTROL` | `status = "ACTIVE" AND state_version = :tkv_iss` | *(Read-only)* |
| **9** | `ConditionCheck` | `TRUST#AUDIT_KEY#<gi_skid>#<gi_skv>` / `CONTROL` | `status = "ACTIVE" AND state_version = :tkv_key` | *(Read-only)* |

#### B. `T12-G` — Grant Expiry Finalization (8 Actions)
- **`canonical_expected_version_map`:** `{"AUDIT_KEY_TRUST":<TKV_KEY>,"EXPIRY":<EV>,"GRANT":<GV>,"ISSUER_TRUST":<TKV_ISS>,"PROPOSAL":<PV>,"RESERVATION":<RV>}`.
1. `Update GRANT#<grant_id>/STATE`: `GRANT_EXPIRY_AUDIT_PENDING` (`GV`), `now_lower >= grant_expires_at` → `EXPIRED` (`GV+1`).
2. `Update EXPIRY#<expiry_id>/STATE`: `PENDING` (`EV`) → `AUDIT_CONFIRMED` (`EV+1`).
3. `ConditionCheck AUDIT_RECEIPT#<grant_issued_audit_id>/VERIFIED`: `VERIFIED` (`GrantIssued`).
4. `ConditionCheck AUDIT_RECEIPT#<expiry_audit_id>/VERIFIED`: `VERIFIED` (Grant-expiry receipt).
5. `ConditionCheck PROPOSAL#<proposal_id>/STATE`: `APPROVED` (`PV`).
6. `ConditionCheck RESERVATION#<canonical_bucket_key>/LOCK`: `GRANT_EXPIRY_AUDIT_PENDING` (`RV`).
7. `ConditionCheck TRUST#ISSUER#<issuer_principal>#<issuer_ver>/CONTROL`: `ACTIVE` (`TKV_ISS`).
8. `ConditionCheck TRUST#AUDIT_KEY#<gi_skid>#<gi_skv>/CONTROL`: `ACTIVE` (`TKV_KEY`).

#### C. `T13` — Emergency Grant Revocation (7 Actions; Clock-Independent)
- **Deterministic IDs:** `revocation_id = hex(H("iam03b-grant-revocation-v1", grant_id, request_id, decimal(GV), decimal(generation), context_digest, reason_code))`; `grant_revoked_audit_id = hex(H("iam03b-audit-v1", "GrantRevoked", grant_id, decimal(GV + 1), payload_digest))`.
- **`canonical_expected_version_map`:** `{"DECISION":<DV>,"GRANT":<GV>,"PROPOSAL":<PV>,"RESERVATION":<RV>}`.
- **Policy Pinning (Approved Alternative A — E-03):** Per `IAM-03B v1.7.1 §16.3`, Action 5 pins the immutable `REVOCATION_POLICY#<policy_version>/IMMUTABLE` resolved by the trusted `T13` entrypoint from `POLICY#REVOCATION/ACTIVE`. No active-pointer `ConditionCheck` is added (`T13` remains **7 actions**). In-flight transactions continue using their originally pinned immutable policy version and digest even if `POLICY#REVOCATION/ACTIVE` changes concurrently; this is a deliberate trade-off and does not guarantee that active-pointer changes are prevented.
1. `Update GRANT#<grant_id>/STATE`: `AVAILABLE` (`GV`) → `REVOCATION_AUDIT_PENDING` (`GV+1`, `revocation_id`).
2. `Update RESERVATION#<canonical_bucket_key>/LOCK`: `APPROVED_HOLD` (`RV`) → `REVOCATION_AUDIT_PENDING` (`RV+1`, `revocation_id`).
3. `ConditionCheck PROPOSAL#<proposal_id>/STATE`: `APPROVED` (`PV`).
4. `ConditionCheck DECISION#<decision_id>/STATE`: `APPROVAL_CONFIRMED` (`DV`).
5. `ConditionCheck REVOCATION_POLICY#<policy_version>/IMMUTABLE`: exact `policy_version`/`policy_digest` and trigger/role scope.
6. `Put REVOCATION#<revocation_id>/STATE`: `attribute_not_exists(PK)`, `status = "PENDING"`, `state_version = 1`, `policy_version`, `payload_digest`, `request_time_status` / clock diagnostics.
7. `Put AUDIT#<grant_revoked_audit_id>/OUTBOX`: `attribute_not_exists(PK)`, `event_type = "GrantRevoked"`, `object_id = grant_id`, `state_version = 1`.

#### D. `T13F` — Revocation Finalization (7 Actions; Clock-Independent)
- **Deterministic ID *(Approved E-01)*:** `finalization_id = hex(H("iam03b-revocation-finalize-v1", revocation_id, grant_id, grant_revoked_audit_id, decimal(GV_pend), decimal(RV_pend)))`.
- **`canonical_expected_version_map`:** `{"DECISION":<DV>,"GRANT":<GV_pend>,"PROPOSAL":<PV>,"RESERVATION":<RV_pend>,"REVOCATION":<RVV>}`. *(Approved Alternative A — E-03: Action 6 checks the exact `REVOCATION_POLICY#<policy_version>/IMMUTABLE` pinned in `RevocationIntent`, even if it is no longer active at `T13F` time.)*
1. `Update GRANT#<grant_id>/STATE`: `REVOCATION_AUDIT_PENDING` (`GV_pend`, `revocation_id`) → `REVOKED` (`GV_pend+1`).
2. `Update RESERVATION#<canonical_bucket_key>/LOCK`: `REVOCATION_AUDIT_PENDING` (`RV_pend`, `revocation_id`) → `REVOKED_HOLD` (`RV_pend+1`).
3. `Update REVOCATION#<revocation_id>/STATE`: `ConditionExpression`: `#st = :pend AND #sv = :rvv AND #pd = :rev_pd`; `UpdateExpression`: `SET #st = :aud_conf, #sv = #sv + :one, #fid = :fid, #grrid = :rev_aid, #grrd = :rev_rcpt_d` (`{"#st":"status","#sv":"state_version","#pd":"payload_digest","#fid":"finalization_id","#grrid":"grant_revoked_receipt_id","#grrd":"grant_revoked_receipt_digest"}`; `{":pend":{"S":"PENDING"},":rvv":{"N":"<RVV>"},":rev_pd":{"S":"<rev_pd>"},":aud_conf":{"S":"AUDIT_CONFIRMED"},":one":{"N":"1"},":fid":{"S":"<fid>"},":rev_aid":{"S":"<rev_aid>"},":rev_rcpt_d":{"S":"<rev_rcpt_d>"}}`).
4. `ConditionCheck PROPOSAL#<proposal_id>/STATE`: `APPROVED` (`PV`).
5. `ConditionCheck DECISION#<decision_id>/STATE`: `APPROVAL_CONFIRMED` (`DV`).
6. `ConditionCheck REVOCATION_POLICY#<policy_version>/IMMUTABLE`: exact `policy_version`/`policy_digest`.
7. `ConditionCheck AUDIT_RECEIPT#<grant_revoked_audit_id>/VERIFIED`: `VERIFIED`, `"GrantRevoked"`, independent trust domain (historical `Approval`/`GrantIssued` receipts excluded).

#### E. `TQ` (4 Actions) & `TQF` (3 Actions) — Pre-`T3F` Trust Quarantine
- **Deterministic ID:** `quarantine_id = hex(H("iam03b-trust-quarantine-v1", target_type, target_id, target_version, request_id, incident_id, payload_digest))`.
- **`canonical_expected_version_map`:** `TQ` = `{"TRUST_CONTROL":<TKV>}`; `TQF` = `{"TRUST_CONTROL":<TKV+1>,"TRUST_INCIDENT":<TIV>}`.
- **Policy Pinning (Approved Alternative A — E-03):** Per `IAM-03B v1.7.1 §16.8`, `TQ` Action 4 pins the immutable `TRUST_POLICY#<policy_version>/IMMUTABLE` resolved by the trusted `TQ` entrypoint from `POLICY#TRUST/ACTIVE`. No active-pointer `ConditionCheck` is added (`TQ` remains **4 actions**). In-flight transactions continue using their originally pinned immutable policy version and digest even if `POLICY#TRUST/ACTIVE` changes concurrently; this is a deliberate trade-off and does not guarantee that active-pointer changes are prevented.
- **`TQ`:** (1) `Update TRUST#<ISSUER|AUDIT_KEY>#.../CONTROL`: `ACTIVE` (`TKV`) → `QUARANTINE_AUDIT_PENDING` (`TKV+1`, `quarantine_id`); (2) `Put TRUST_INCIDENT#<quarantine_id>/STATE`: `attribute_not_exists(PK)`, `PENDING`, `SV=1`; (3) `Put AUDIT#<quarantine_audit_id>/OUTBOX`: `attribute_not_exists(PK)`, `"IssuerTrustQuarantined"` | `"AuditKeyQuarantined"`, `SV=1`; (4) `ConditionCheck TRUST_POLICY#<policy_version>/IMMUTABLE`.
- **`TQF`:** (1) `Update TRUST#<ISSUER|AUDIT_KEY>#.../CONTROL`: `QUARANTINE_AUDIT_PENDING` (`TKV+1`) → `QUARANTINED` (`TKV+2`); (2) `Update TRUST_INCIDENT#<quarantine_id>/STATE`: `PENDING` (`1`) → `AUDIT_CONFIRMED` (`2`); (3) `ConditionCheck AUDIT_RECEIPT#<quarantine_audit_id>/VERIFIED`: `VERIFIED`.

---

## 5. Durable Audit Outbox

- **Atomic Recording:** Every state-creating/transitioning transaction (`T0`, `T1`, `T2`, `T4`, `T1E`, etc.) writes its `AUDIT#<audit_id>/OUTBOX` item inside the same `TransactWriteItems` call. An outbox failure aborts the state transition.
- **Canonical Payload & Digest:** `T0` persists the full JCS-canonicalized validated intake event + intake metadata; `audit_payload_digest = sha256(canonical_payload_bytes).hexdigest()`; `audit_id = hex(H("iam03b-audit-v1", event_type, object_id, decimal(state_version), audit_payload_digest))`.
- **Outbox Delivery & Retries:** A separate delivery worker reads `PENDING` outbox items and writes immutable bytes to the WORM audit sink (Phase 2+: S3 Object Lock) using `audit_id` as the sink idempotency key. Transient failures retry with exponential backoff + jitter; lost acknowledgements are resolved by querying the sink by `audit_id` and comparing `audit_payload_digest`.
- **Duplicate Delivery & Receipt Validation:** Identical `audit_id` + identical `audit_payload_digest` is idempotent; identical `audit_id` + different digest triggers a security quarantine alert. A separate receipt-verifier role independently verifies sink bytes/signatures and conditionally creates `AUDIT_RECEIPT#<audit_id>/VERIFIED` (`attribute_not_exists(PK)`).
- **Archival & Policy-Controlled Removal (`B2B-3` — 4-Action `TransactWriteItems` Contract):**
  - `PENDING` `AuditOutbox` items carry **no TTL** and must never be removed.
  - **Separated Archival Responsibilities (`E-05`):**
    - **Receipt Verifier:** Independently verifies WORM sink evidence and conditionally creates the immutable `AuditReceipt` (`AUDIT_RECEIPT#<audit_id>/VERIFIED`); does **not** write archive metadata to `AuditOutbox`.
    - **Archival Finalizer:** Writes archive metadata (`archived_at`, `archive_sink_id`, `archive_object_key`, `archive_record_version`, `archive_receipt_id`, `archive_payload_digest`) onto `AUDIT#<audit_id>/OUTBOX` **only after** verifying `delivery_state = "DELIVERED"`, a `VERIFIED` `AuditReceipt` exists, WORM sink coordinates (`sink_id`, `sink_object_key`, `sink_record_version`) match the `AuditReceipt`, and `archive_payload_digest == payload_digest`; does **not** create or replace `AuditReceipt`.
    - **Retention Remover:** Preserved as a separate responsibility executing the 4-action removal `TransactWriteItems` contract below.
  - **Archival Metadata Finalization Contract (2-Action `TransactWriteItems` across 2 Distinct `(PK, SK)` Targets):**
    - *Token Identity (`F5`):* `variant_id = "AUDIT_OUTBOX_ARCHIVE_FINALIZE"`, `operation_id = audit_id`, `canonical_expected_version_map = {"AUDIT_OUTBOX": <osv>}`, `ClientRequestToken` per `§4` (retries reusing the same token must preserve the exact original `archived_at` timestamp; if `archived_at` is recomputed, derive a new token).
    1. **Pre-Write Verification:** Strongly read `AUDIT#<audit_id>/OUTBOX` (`delivery_state == "DELIVERED"`, `schema_version == "iam03b-v1"`) and `AUDIT_RECEIPT#<audit_id>/VERIFIED` (`status == "VERIFIED"`, `audit_id == :aid`, `payload_digest == :pd`), extracting exact WORM coordinates (`sink_id`, `sink_object_key`, `sink_record_version`).
    2. **A1 (`Update` `PK = "AUDIT#<audit_id>"`, `SK = "OUTBOX"`):** `ConditionExpression`: `attribute_exists(PK) AND delivery_state = :deliv AND schema_version = :sv AND audit_id = :aid AND payload_digest = :pd AND state_version = :osv AND attribute_not_exists(archived_at)`; `UpdateExpression`: `SET archived_at = :arch_ts, archive_sink_id = :sid, archive_object_key = :skey, archive_record_version = :sver, archive_receipt_id = :aid, archive_payload_digest = :pd, state_version = state_version + :one`.
    3. **A2 (`ConditionCheck` `PK = "AUDIT_RECEIPT#<audit_id>"`, `SK = "VERIFIED"`):** `ConditionExpression`: `status = :ver AND audit_id = :aid AND payload_digest = :pd AND sink_id = :sid AND sink_object_key = :skey AND sink_record_version = :sver`.
    4. **Idempotent Retry vs. Fail-Closed Conflict:** On `TransactionCanceledException`, timeout, or lost response, execute 2-item `TransactGetItems` (`AUDIT#<audit_id>/OUTBOX`, `AUDIT_RECEIPT#<audit_id>/VERIFIED`). If `archived_at` already exists at `osv + 1` and all `archive_*` fields match the verified `AuditReceipt` and `payload_digest`, treat as `COMMITTED`. If `attribute_not_exists(archived_at)` and `state_version == osv`, treat as `RETRYABLE`. If any field conflicts, **fail closed**.
    5. **Separation of Duties:** Outbox delivery workers may only transition `delivery_state` (`PENDING` → `DELIVERED`) and **must not** hold IAM permissions to write `archived_at` or `archive_*` attributes.
  - **Retention Grace Period (`E-02`):** `outbox_post_receipt_grace_seconds = 86400` (24 hours). `DELIVERED` `AuditOutbox` items become eligible for removal **only** after WORM archival (`archived_at` and WORM bindings recorded), independent `AuditReceipt` verification (`VERIFIED`), and the 24-hour grace period (`archived_at <= now_lower - outbox_post_receipt_grace_seconds`, where `now_lower = estimate - epsilon` per `§3` is recalculated on every fresh attempt and fails closed if missing, stale, skewed, or non-finite). `AUDIT_RECEIPT#<audit_id>/VERIFIED` remains **permanent (no TTL)**.
  - Removal executes via a 4-action `TransactWriteItems` call across **4 distinct `(PK, SK)` targets** (never a standalone `DeleteItem`, and with **no** 5th tombstone action):
    - *Token Identity (`F5`):* `variant_id = "AUDIT_OUTBOX_RETENTION_REMOVE"`, `operation_id = audit_id`, `canonical_expected_version_map = {"AUDIT_OUTBOX": <osv>, "AUDIT_RETENTION_POLICY_ACTIVE": <apv>}`, `ClientRequestToken` per `§4`.
    1. **`Delete` `AUDIT#<audit_id>/OUTBOX`:** `delivery_state = :deliv AND schema_version = :sv AND state_version = :osv AND payload_digest = :pd AND archived_at = :obs_arch_at AND archived_at <= :max_archived_at AND archive_receipt_id = :aid AND archive_payload_digest = :pd AND archive_sink_id = :sid AND archive_object_key = :skey AND archive_record_version = :sver` (`:max_archived_at = now_lower - outbox_post_receipt_grace_seconds`, derived transaction value).
    2. **`ConditionCheck` `AUDIT_RECEIPT#<audit_id>/VERIFIED`:** `status = :ver AND audit_id = :aid AND payload_digest = :pd AND sink_id = :sid AND sink_object_key = :skey AND sink_record_version = :sver` (`AuditReceipt` remains **permanent, no TTL**).
    3. **`ConditionCheck` `AUDIT_RETENTION_POLICY#<policy_version>/IMMUTABLE`:** `immutable = :true AND policy_version = :pv AND policy_digest = :pol_d AND require_verified_receipt = :true AND require_worm_archive = :true AND outbox_post_receipt_grace_seconds = :grace`.
    4. **`ConditionCheck` `POLICY#AUDIT_RETENTION/ACTIVE`:** `policy_type = :ar AND active_policy_version = :pv AND active_policy_digest = :pol_d AND state_version = :apv` (`:ar = "AUDIT_RETENTION"`).
  - **Atomic `TransactGetItems` Recovery, Failure Classification & Post-10m Protocol (`F5`):**
    - On `TransactionInProgressException`, back off and retry with the **exact same** `ClientRequestToken` and `canonical_txn_spec`. On `TransactionCanceledException`, `IdempotentParameterMismatchException`, `InternalServerError`, timeout, or throttling/conflict after a prior timeout, execute an atomic 4-item `TransactGetItems` validating all four records: (1) `AUDIT#<audit_id>/OUTBOX`, (2) `AUDIT_RECEIPT#<audit_id>/VERIFIED`, (3) `AUDIT_RETENTION_POLICY#<policy_version>/IMMUTABLE`, and (4) `POLICY#AUDIT_RETENTION/ACTIVE`:
    - **`COMMITTED` (`LOGICALLY_DELETED_BY_AUTHORIZED_RETENTION` + `ATTRIBUTION_AMBIGUOUS`):** `OUTBOX` absence and `AuditReceipt` verification alone do **not** prove a committed retention transaction under the original policy or threshold. Observing `POLICY#AUDIT_RETENTION/ACTIVE` post-recovery is **not** commit evidence (it proves neither that Action 4 succeeded nor which policy version was active at deletion commit time; a later active-pointer change never invalidates a deletion that committed under an earlier active policy). Furthermore, IAM/SCP isolation restricts *who* may call `DeleteItem` on `AUDIT#*`, and verifying the deployed Retention Remover code (TCB) establishes only that the deployed service implements the 4-action contract — neither IAM/SCP isolation nor TCB code verification alone proves that a particular ambiguous deletion executed all 4 actions or passed Action 4 (`§8`). Logical deletion may be classified as **`LOGICALLY_DELETED_BY_AUTHORIZED_RETENTION`** (do not retry) **only** when all four hold: (1) `OUTBOX` is absent, (2) `AUDIT_RECEIPT#<audit_id>/VERIFIED` is `VERIFIED` with WORM `sink_*` coordinates, (3) `AUDIT_RETENTION_POLICY#<policy_version>/IMMUTABLE` is verified (`immutable == true`, `require_verified_receipt == true`, `require_worm_archive == true`, `outbox_post_receipt_grace_seconds == grace`), and (4) deployed IAM/SCP exclusive-deletion isolation **and** deployed Retention Remover TCB verification (`§8`/`§8.1`) are established. Exact transaction, worker, threshold, and commit-time policy attribution remains **`ATTRIBUTION_AMBIGUOUS`** from DynamoDB state alone (CloudTrail DynamoDB Data Events provide forensic corroboration only, not atomic proof).
    - **`RETRYABLE` (All 4 records match original `canonical_txn_spec`):** Requires (1) `OUTBOX` present with `delivery_state == "DELIVERED"`, `schema_version == "iam03b-v1"`, `state_version == osv`, `payload_digest == pd`, `archived_at == obs_arch_at`, `archive_receipt_id == aid`, `archive_payload_digest == pd`, `archive_sink_id == sid`, `archive_object_key == skey`, `archive_record_version == sver`; (2) `AUDIT_RECEIPT` `VERIFIED` with matching `audit_id`, `payload_digest`, and WORM `sink_*` coordinates; (3) `AUDIT_RETENTION_POLICY#<pv>/IMMUTABLE` present with `immutable == true`, `policy_version == pv`, `policy_digest == pol_d`, `require_verified_receipt == true`, `require_worm_archive == true`, `outbox_post_receipt_grace_seconds == grace`; and (4) `POLICY#AUDIT_RETENTION/ACTIVE` unchanged (`active_policy_version == pv`, `active_policy_digest == pol_d`, `state_version == apv`). The **same `ClientRequestToken`** may be reused **only** within the 10-minute DynamoDB idempotency window **and** with the **exact original `canonical_txn_spec`** (including identical `max_archived_at`, `osv`, `pv`, and `apv`). Any changed parameter (such as a recalculated `now_lower`/`max_archived_at`) or an expired 10-minute window **requires a new `ClientRequestToken`** (Action 1 `#sv = :osv AND archived_at = :obs_arch_at` protects against late commit of an earlier timed-out attempt).
    - **`POLICY_SUPERSEDED` (Abandon old attempt & re-evaluate):** If `OUTBOX` remains present at exact pre-state (`DELIVERED`, `state_version == osv`, `archived_at == obs_arch_at`) and `POLICY#AUDIT_RETENTION/ACTIVE` changed (`apv` or `pv` advanced), abandon the old attempt (**never** reuse the old `ClientRequestToken`), re-evaluate eligibility against the new active `AUDIT_RETENTION_POLICY`, and—if eligible—submit a fresh 4-action transaction with a new `ClientRequestToken` bound to the new active policy version and `APV`. (A changed active pointer while `OUTBOX` remains intact is normal policy advancement, not a terminal security failure.)
    - **`FAIL_CLOSED` (Insufficient or contradictory evidence):** Missing/unverified `AUDIT_RECEIPT`, missing/invalid `AUDIT_RETENTION_POLICY`, unverified IAM/SCP exclusive-deletion isolation or unverified Retention Remover TCB when `OUTBOX` is absent, forensic evidence of an alternate/unauthorized deletion path, or mixed/conflicting `OUTBOX` state (`PENDING`, `state_version != osv`, `archived_at != obs_arch_at`) **fails closed**.
- **Failure / Audit Outage Behavior:** During sink unavailability, pending states (`*_AUDIT_PENDING`) remain fenced and non-consumable; no finalizer (`T3F`, `T5`, `T12-*`, `T13F`) can advance state without a `VERIFIED` `AuditReceipt`.

### 5.1 Independent transaction witness

The audit outbox is evidence that a lifecycle transaction committed an audit payload. It is not independently
sufficient evidence that the transaction was authorized or that the exact request was executed.

A dedicated Transaction Witness shall only create authority-bearing witness evidence after an independent
commit/proof sequence:

1. The exact typed transaction variant is selected by fixed operation-specific code.
2. The witness binds the operation ID, account, Region, table ARN, principal/session, policy digest,
   request nonce, exact action list, exact `(PK, SK)` targets, condition expressions/values, and expected
   pre/post state/version maps.
3. The witness submits the exact signed request envelope to the DynamoDB transaction builder.
4. DynamoDB returns committed or cancelled.
5. Strong consistent reads of every participant verify the exact resulting state/version map.
6. The independently retained commit/proof source correlates the request and outcome to the signed envelope.
7. The witness signs and retains a manifest containing only verified evidence.

The proposed proof source must not be the same component that constructs, submits, and attests the transaction.
Suitable production evidence sources require an independent AWS control-plane or data-evidence mechanism,
not DynamoDB Streams alone. DynamoDB Streams do not include complete transaction action lists or
`ConditionCheckItem` expressions. A strong state read after commit proves only resulting state, not the exact
request or the principal that issued it.

The witness compromise assumption is:

- A compromised lifecycle builder cannot self-attest an authorized commit.
- A compromised witness may still fabricate witness evidence unless it is independently isolated and audited.
- A compromised witness and compromised approval/policy source together would exceed the assumed trust boundary.
- Witness evidence is rejected if it is unsigned, mismatched, uncorrelated, or contradicted by the independent
  commit source.

CloudTrail/DynamoDB control-plane evidence, a dedicated transaction ledger, or an equivalent independently
retained and signed mechanism remains an implementation-stage decision. The chosen mechanism shall independently
demonstrate the actual request and commit outcome; an application-generated journal is supplementary only.

---

## 6. Crash and Recovery Semantics

| Failure Mode | System Behavior & Recovery |
|---|---|
| **Process crash before commit** | DynamoDB `TransactWriteItems` is all-or-nothing; no partial items exist. Stale `T0` lease expires after `now_lower > lease_expires_at` and `recover_stale_event` advances `lease_epoch`. |
| **Worker crash after commit (lost response)** | Deterministic keys allow strong-read recovery without minting a second lease or duplicate `Proposal`/`Decision`/`ExpiryIntent`. |
| **Network timeout / ambiguous outcome** | Never blindly assume failure or success. Strongly read all transaction participants before deciding to recover, retry identically, or fail closed. |
| **DynamoDB throttling (`ProvisionedThroughputExceededException`)** | Bounded exponential backoff with jitter reusing identical `ClientRequestToken` and payload; exhausted budgets surface `RemediationExecutionError` and leave fences intact. |
| **`TransactionCanceledException`** | Strongly read participants to classify idempotent retry vs. lost race (`None`) vs. integrity conflict (`PermissionError` / error). |

---

## 7. External S3 Operation Boundaries

- **No Atomic DynamoDB + S3 Transactions:** DynamoDB `TransactWriteItems` commits only within DynamoDB; it cannot atomically include S3 `PutPublicAccessBlock` calls or external audit-sink writes.
- **Stale-Worker Fencing Limitation:** As documented in [IAM-03B v1.7.1 §17.5](IAM-03B-v1.7.1.md#L1288-L1300), DynamoDB `generation` and `state_version` checks **cannot** stop a worker that passed a pre-call DynamoDB check, paused (e.g., Lambda freeze or network stall), and resumed to send a stale S3 API request.
- **No Exactly-Once S3 Execution Claim:** Ambiguous S3 HTTP responses (`OUTCOME_UNKNOWN`) must remain fenced (`T10R`) without automatic redispatch.
- **Realistic Guarantees:**
  1. Durable, linearized **application-level** state and single-claim `Grant`/`DispatchPermit` accounting inside DynamoDB.
  2. Fail-closed `DRY_RUN` enforcement until an externally enforceable S3 request-time authorization boundary (e.g., a request-validating S3 execution broker or dynamic policy mechanism verified against pause/resume attacks) is selected, deployed, and tested.

---

## 8. Security Architecture

- **Least-Privilege IAM:** Separate Lambda execution roles ([IAM-03B v1.7.1 §17.2](IAM-03B-v1.7.1.md#L1241-L1263)):
  - Intake/Store roles: scoped `dynamodb:GetItem`, `PutItem`, `UpdateItem`, `DeleteItem` (pre-proposal `Event` reset only), `ConditionCheckItem`, `TransactWriteItems` on the single table ARN. Explicitly deny `Scan`, `BatchWriteItem`, `DeleteTable`, and `s3:PutBucketPublicAccessBlock` while `LIVE` is disabled.
  - Delivery worker: read `AuditOutbox` + transition `PENDING` → `DELIVERED` + append to sink; **no** write access to `archived_at`/`archive_*`, `AuditReceipt`, or lifecycle items.
  - Receipt verifier: verify-only sink access + conditional `PutItem` (`attribute_not_exists(PK)`) on `AUDIT_RECEIPT#*` (`SK = VERIFIED`) inside `TransactWriteItems`; no `AuditOutbox` or lifecycle/trust writes.
  - Archival finalizer: 2-action `TransactWriteItems` (`UpdateItem` on `AUDIT#<audit_id>/OUTBOX` setting `archived_at`/`archive_*` + `ConditionCheckItem` on `AUDIT_RECEIPT#<audit_id>/VERIFIED`); no `DeleteItem` or `PENDING` → `DELIVERED` writes.
  - Retention remover: 4-action `TransactWriteItems` (`DeleteItem` on `AUDIT#<audit_id>/OUTBOX` + `ConditionCheckItem` on `AUDIT_RECEIPT#<audit_id>/VERIFIED`, `AUDIT_RETENTION_POLICY#<policy_version>/IMMUTABLE`, `POLICY#AUDIT_RETENTION/ACTIVE`); no `PutItem`/`UpdateItem`.
  - Schema migrator: conditional `TransactWriteItems` (`UpdateItem` on `LEGACY_UNVERSIONED_V0` mutable target + `PutItem`/`UpdateItem` on `SCHEMA_MIGRATION#<migration_id>/STATE`); no `DeleteItem` or immutable-entity writes.
  - **Crucial IAM limit:** IAM/SCP policies authorize DynamoDB APIs and PK prefixes (`LeadingKeys`), but **cannot** enforce sort-key isolation, mandatory multi-action transaction structure (e.g., all 4 Retention Remover actions), or `ConditionExpression` correctness (`#sv = :osv`, `#arch_at <= :max_archived_at`); transaction-building code (TCB), simulator/integration tests, negative IAM tests, and CloudTrail DynamoDB Data Events are required alongside IAM/SCPs.

### 8.1 Effective IAM and principal separation

The single-table design shall not be described as protected by `dynamodb:LeadingKeys` alone.
`dynamodb:LeadingKeys` constrains the partition key. Sort-key isolation and exact business-state transitions
shall be enforced by fixed composite keys, fixed transaction code, strong pre/post conditions, and deployment
tests. A separate table or key-specific identity mechanism remains a valid future deployment design if it
can provide a stricter physical boundary.

Every principal shall receive positive permissions for only the named transaction variants it owns:

| Principal | Permitted operations | Exact key/identity boundary |
|---|---|---|
| Event Intake/Recovery | T0/T1/T1F/T1X/T1E reads and fixed writes | Event, Idempotency, Proposal, Reservation, Expiry and Audit namespaces only |
| Approval Service | T2/T4 fixed reads/writes | Proposal, Reservation, Decision, Policy and Approval Outbox namespaces only |
| Grant Issuer | T3 fixed reads/writes | Grant creation only; no receipt writes; exact approval receipt, policy and trust-control keys |
| Grant Finalizer | T3F fixed reads/updates | Exact Grant, Proposal, Decision, Reservation, policy, receipt and trust-control versions |
| Execution Controller | T6/T6F/T9/T10 fixed reads/writes | Exact Grant/Proposal/Reservation/Execution/Dispatch/receipt/policy/trust keys |
| Audit Delivery | Outbox read, `PENDING` → `DELIVERED` update, and sink append only | `AUDIT#*` (`OUTBOX`) only; denied `archived_at`/`archive_*`, `DeleteItem`, `AUDIT_RECEIPT#*` |
| Receipt Verifier | Exact immutable `AuditReceipt` `PutItem` inside `TransactWriteItems` | `AUDIT_RECEIPT#*` (`VERIFIED`) only; no `AuditOutbox`, lifecycle, or trust updates |
| Archival Finalizer | 2-action archive-metadata `TransactWriteItems` (`§5`) | `UpdateItem` on `AUDIT#*` (`OUTBOX`) + `ConditionCheckItem` on `AUDIT_RECEIPT#*` (`VERIFIED`) only; no `DeleteItem` |
| Retention Remover | 4-action retention-removal `TransactWriteItems` (`§5`) | `DeleteItem` on `AUDIT#*` (`OUTBOX`) + `ConditionCheckItem` on `AUDIT_RECEIPT#*`, `AUDIT_RETENTION_POLICY#*`, `POLICY#AUDIT_RETENTION` only |
| Schema Migrator | Conditional `LEGACY_UNVERSIONED_V0` migration `TransactWriteItems` (`§1.6`) | `UpdateItem` on target mutable key + `PutItem`/`UpdateItem` on `SCHEMA_MIGRATION#*` only; no `DeleteItem` or immutable-entity writes |
| Lifecycle Finalizer | T11/T12/T13F/TQF fixed variants | Exact terminal lifecycle, release and receipt keys |
| Revocation Service | T13 fixed variant | Exact Grant/Reservation/Proposal/Decision/Revocation/Outbox keys |
| Trust Quarantine | TQ fixed variant | Exact Issuer/Audit-Key trust-control version, TrustIncident, TrustPolicy and Outbox |

Every underlying action in `TransactWriteItems` shall require:

- the table/region/account resource;
- `dynamodb:EnclosingOperation = "TransactWriteItems"` for the underlying action;
- `dynamodb:LeadingKeys` matching the exact partition-key prefix or exact authorized runtime key;
- a positive action-specific allow (`PutItem`, `UpdateItem`, `DeleteItem`, or `ConditionCheckItem`);
- no direct call outside `TransactWriteItems`.

The dedicated **T6 Execution Controller Gateway** shall be authorized for exactly:

1. `UpdateItem` `GRANT#<grant_id>/STATE`.
2. `ConditionCheckItem` `PROPOSAL#<proposal_id>/STATE`.
3. `UpdateItem` `RESERVATION#<canonical_resource_key>/LOCK`.
4. `PutItem` `EXECUTION#<execution_id>/STATE`.
5. `ConditionCheckItem` exact Approval receipt.
6. `ConditionCheckItem` exact GrantIssued receipt.
7. `ConditionCheckItem` `POLICY_VERSION#<policy_version>/IMMUTABLE`.
8. `PutItem` exact `"ExecutionClaimed"` AuditOutbox.
9. `ConditionCheckItem` exact Issuer trust-control version.
10. `ConditionCheckItem` exact Audit-Key trust-control version.
11. `PutItem` `TXN_COMMIT#<execution_id>/T6` (immutable commit record; `UpdateItem`/`DeleteItem` on `TXN_COMMIT#*` explicitly denied to all routine roles).

The role shall receive no T6 permission for an unrelated Decision, quarantine incident, revocation intent,
receipt namespace, or TrustControl version. Receipt permissions are `ConditionCheckItem` only unless the
separate Receipt Verifier creates an exact receipt. **IAM policies alone (`EnclosingOperation`, `LeadingKeys`, `PutItem`-only) do not validate `ConditionExpression`s, attribute values, or commit-record immutability; those guarantees depend on trusted Gateway transaction-builder code, SCPs, and permission boundaries.**

Direct lifecycle mutation denial shall be explicit for all routine principals. It shall apply to direct calls
with no enclosing operation and to calls inside unsupported APIs. Permission boundaries and SCPs shall preserve
these denies and prohibit Scan, BatchWriteItem, table administration, and generic transaction proxies.
Effective AWS policy behavior, permission-boundary interaction, and SCP interaction remain implementation-stage
validation assumptions. The following are explicitly not implementation guarantees:

- that a policy example has been deployed;
- that IAM has validated a sort key or ConditionExpression;
- that policy simulation proves a concrete runtime principal;
- that AWS account or Region isolation has been operationally tested.
- **Fail-Closed Authorization & Approval Evidence:** `ProposalAuthorizationProvider` derives canonical `ProposalContext` (`context_digest`) from the immutable EventBridge event; `T2` binds authenticated IdP/MFA approval assertions (`subject`, `policy_version`, `TTL`).
- **Grant Lifecycle & Replay Resistance:** Grants start `ISSUANCE_AUDIT_PENDING` (`T3`), activate only via `T3F` with verified `AuditReceipt` + `ACTIVE` trust controls, and are consumed once via `T6` (`AVAILABLE` → `CONSUMED`, `grant_consumed = True`). `owner_token` and `grant_token` are stored only as SHA-256 hex digests and redacted from all status views.

---

## 9. Migration Strategy

1. **Current Baseline:** In-memory `IdempotencyStore` in [`lambda/remediation_engine/idempotency.py`](../../lambda/remediation_engine/idempotency.py), with separate `_DEFAULT_IDEMPOTENCY_STORE` instances in `orchestrator.py` and `remediation_engine.py`.
2. **Persistence Adapter (`DynamoDBIdempotencyStore`):**
   - Extract shared types (`EventStatus`, `DecisionType`, `ProposalContext`, `DecisionIntent`, `ReservationStatus`, `ProposalStatus`, JCS canonicalizer, `H(domain, ...)`) into a shared store interface/module.
   - Implement `DynamoDBIdempotencyStore` in `lambda/remediation_engine/dynamodb_store.py` accepting an injected `boto3` DynamoDB client.
3. **Backward Compatibility & Controlled Stages:**
   - **Stage 1 (Phase 1):** Implement `T0`, `T1`, `T2`, `T4`, `T1E`, and sanitized reads in `DynamoDBIdempotencyStore`; keep `T3`/`T3F`/`T6` fail-closed and `DRY_RUN` only. Unify store injection across `orchestrator.py` and `remediation_engine.py`.
   - **Stage 2 (Phase 2):** Implement WORM sink, `AuditReceipt` verifier, `T3`/`T3F`, `T6`, `T7`/`T12-G`, `T11`/`T12-R`, `T13`/`T13F`, `TQ`/`TQF`, and isolated AWS Terraform/IAM tests (`DRY_RUN` only).
   - **Stage 3:** External S3 stale-worker boundary verification before any `LIVE` review.
4. **Rollback Strategy:**
   - Revert composition-root store wiring to the previous release tag.
   - **Never** silently fall back to in-memory `IdempotencyStore` when DynamoDB is configured and unreachable (prevents split-brain duplicate processing).
   - **Never** delete or purge the DynamoDB table during rollback; retain all `Event`, `Proposal`, `Decision`, `ExpiryIntent`, and `AuditOutbox` records intact.

---

## 10. Open Decisions & Dependencies

1. **Clock authority & `epsilon` bound:** Runtime time source and latency/operational validation of the provisional **1-second** uncertainty target ([ADR-2A5-003](PHASE-2A.5-ARCHITECTURE-OWNER-DECISION-RECORD.md)) and **120-second** initial attestation TTL ([ADR-2A5-002](PHASE-2A.5-ARCHITECTURE-OWNER-DECISION-RECORD.md)) for Lambda/Step Functions workers.
2. **Phase 2 WORM audit sink & key custody:** S3 Object Lock Compliance configuration, retention period, and independent emergency trust domain for `T13F`/`TQF`.
3. **Authenticated human approval service:** IdP/MFA integration and separation-of-duty policy for `T2`/`T4`.
4. **External S3 stale-worker boundary:** Mechanism selection and adversarial pause/resume verification prior to any `LIVE` enablement.
5. **Local test dependency:** Whether to use pure `unittest.mock` / local `TransactWriteItems` simulator only, or add `boto3`/`moto` to dev test dependencies.
6. **IAM implementation & deployment authorization:** Effective principal/action/LeadingKeys/EnclosingOperation policies, permission boundaries and SCPs remain unvalidated; **IAM policy implementation and AWS deployment each require separate explicit authorization.**
7. **Independent commit evidence:** The Transaction Witness transport and independent AWS transaction-evidence source remain unselected.
8. **Executable expression validation:** DynamoDB expression names, values, attribute types and branch-specific T11/T12-S/T12-R contracts require implementation-stage contract tests.
9. **Transaction-contract blockers (`B2`–`B5`, `B7`) & Phase 7G.4-R2 contracts — CLOSED (Design Decisions):** `T5` (§4.2), `T8E` (§4.3), `T8N` (§4.4), `T12-P` (§4.5), `T12-A` (§4.6), **B7** Alternative C (`T11Q` → `T12-RQ` → `T8N-Q`, §4.7), and Phase 7G.4-R2 (`T1` initial-only 6 actions, `T3` `APPROVAL_AUDIT_PENDING` pre-state, `T6` 11 actions with `TXN_COMMIT#<execution_id>/T6` and dedicated `T6` Gateway, `POLICY_VERSION#<policy_version>/IMMUTABLE`, RFC 8785 JCS) are all specified at the architecture-decision and contract level (**NOT IMPLEMENTED / `DRY_RUN`-Only / Implementation-ready: No**).
10. **B1 (`T4` rejection `event_type` literal), D3 (`T1X`/`T1E` expiry `event_type` literal), & B7 (`QuarantineReleaseRequested`) — CLOSED (Design Decisions):** Registered as `ProposalRejectionIntentReserved`, `ProposalExpiryIntentReserved`, and `QuarantineReleaseRequested` respectively.
11. **B6/B8 (`T5`/`TQ` trust-revocation race & Policy B) & B7 (`RELEASE_AUDIT_PENDING` Alternative C recovery) — CLOSED (Design Decisions):** Approved Policy B (`T5 = 4`, `T11-V3 = 5`, `T12-R-V3 = 6`) and **B7** Alternative C (`T11Q` → `T12-RQ` → `T8N-Q`, §4.7) with Witness KMS ECC P-256 + Approach B Gateways + `QUARANTINED` (post-`TQF`) prerequisite. *(Note: if `TQ` quarantines `T12-P`/`T12-A` expiry keys before finalization, fail-closed hold still applies.)*
12. **Proposal-creation & `T6` claim `event_type` literals — CLOSED (Design Decisions):** Registered as `"ProposalCreated"` (`T1`/`T8E`/`T8N`/`T8N-Q`/`T12-P-T1E`) and `"ExecutionClaimed"` (`T6`). *(Not yet implemented in source code.)*
13. **Option D `Proposal` identity model (`workflow_execution_arn` + UUIDv4 `execution_id` + `EXEC_ID` reservation) — CLOSED (Design Decision):** `Proposal` persists immutable top-level `workflow_execution_arn` and UUIDv4 `execution_id` (both bound in RFC 8785 JCS `ProposalContext` and `EXEC_ID#<execution_id>/RESERVE`); replacement proposals retain `workflow_execution_arn` and receive a new `execution_id`. *(Not yet implemented in `idempotency.py`, which still uses `json.dumps` and lacks `workflow_execution_arn` and RFC 8785 JCS conformance.)*

## 11. DDB-01A Design-Completion Status

The design-completion status for this document is:

- **Documented design:** Complete for the bounded role, witness, T11, T12-S and T12-R blocker corrections above.
- **Accepted design:** Not claimed until the named authority and technical owner review these corrections.
- **Implementation-ready:** No.
- **Implementation-tested:** No.
- **Production-ready:** No.
- **AWS policy/IAM validated:** No.
- **LIVE remediation approved:** No.

This status preserves `DRY_RUN` as the only supported execution mode and records external S3 stale-worker,
clock uncertainty, KMS revocation, WORM retention, and independent audit trust as unresolved deployment
limitations. No later transaction proof or audit receipt changes these unresolved external boundaries.
