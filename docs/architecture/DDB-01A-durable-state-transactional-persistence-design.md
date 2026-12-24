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
| **Event** | `EVENT#<scoped_event_key>` | `STATE` | `status`, `state_version`, `original_event_digest`, `current_attempt_id`, `proposal_sequence`, `owner_token_hash`, `lease_epoch`, `claimed_at`, `lease_expires_at`, `clock_epsilon`, `proposal_id` |
| **EventIdempotency** | `EVENT_IDEM#<scoped_event_key>` | `INTAKE` | `original_event_digest`, `canonicalization_version`, `initial_request_id`, `attempt_id`, `current_attempt_id`, `proposal_sequence`, `intake_status`, `state_version` |
| **Proposal** | `PROPOSAL#<proposal_id>` | `STATE` | `event_id`, `bucket_name`, `bucket_arn`, `account`, `region`, `action`, `context_canonical_json`, `context_digest`, `original_event_digest`, `approval_deadline`, `bucket_lock_generation`, `status`, `state_version`, `decision_intent_id`, `expiry_intent_id`, `pending_decision` |
| **Reservation** | `RESERVATION#<canonical_bucket_key>` | `LOCK` | `proposal_id`, `generation`, `owner_token_hash`, `context_digest`, `deadline`, `status` (`HELD`, `EXPIRY_AUDIT_PENDING`, `APPROVED_HOLD`, `EXECUTING`, `REVOCATION_AUDIT_PENDING`, `REVOKED_HOLD`, `RELEASE_AUDIT_PENDING`, `RELEASED`), `state_version` |
| **Decision** | `DECISION#<decision_id>` | `STATE` | `proposal_id`, `event_id`, `decision` (`APPROVE`/`REJECT`), `bucket_name`, `generation`, `deadline`, `request_idempotency_key`, `status`, `state_version` |
| **ExpiryIntent** | `EXPIRY#<expiry_id>` | `STATE` | `proposal_id`, `event_id`, `bucket_name`, `generation`, `deadline`, `request_idempotency_key`, `status`, `state_version` |
| **AuditOutbox** | `AUDIT#<audit_id>` | `OUTBOX` | `audit_id`, `event_type`, `object_id`, `state_version`, `payload_digest`, `canonical_payload`, `delivery_state` (`PENDING`, `DELIVERED`) |
| **Grant** *(Phase 2+)* | `GRANT#<grant_id>` | `STATE` | `proposal_id`, `decision_id`, `bucket_name`, `grant_token_hash`, `grant_expires_at`, `generation`, `owner_token_hash`, `status` (`ISSUANCE_AUDIT_PENDING`, `AVAILABLE`, `CONSUMED`, `REVOCATION_AUDIT_PENDING`, `REVOKED`, `GRANT_EXPIRY_AUDIT_PENDING`, `EXPIRED`), `grant_consumed`, `state_version` |
| **AuditReceipt** *(Phase 2+)* | `AUDIT_RECEIPT#<audit_id>` | `VERIFIED` | `audit_id`, `event_type`, `object_id`, `proposal_id`, `generation`, `context_digest`, `payload_digest`, `sink_record_version`, `sink_acceptance_time`, `verifier_id`, `key_id`, `status` (`VERIFIED`), immutable (no TTL) |
| **TrustControl** *(Phase 2+)* | `TRUST#ISSUER#<principal>#<ver>` / `TRUST#AUDIT_KEY#<key_id>#<ver>` | `CONTROL` | `status` (`ACTIVE`, `QUARANTINE_AUDIT_PENDING`, `QUARANTINED`), `state_version`, `quarantine_id` |
| **RecoveryRequest** *(Phase 2+)* | `RECOVERY#<recovery_id>` | `STATE` | `recovery_id`, `old_proposal_id`, `new_proposal_id`, `old_generation`, `new_generation`, `old_reservation_version` (`RV`), `recovery_payload_digest`, `status` (`RECOVERY_AUDIT_PENDING`, `AUDIT_CONFIRMED`), `recovery_state_version` (`RCV`), `finalization_id`, `recovery_auth_receipt_id`, `takeover_receipt_id` |
| **RevocationIntent** *(Phase 2+)* | `REVOCATION#<rev_id>` | `STATE` | `revocation_id`, `grant_id`, `proposal_id`, `decision_id`, `generation`, `context_digest`, `reason_code`, `status` (`PENDING`, `AUDIT_CONFIRMED`), `state_version` |
| **Execution** *(Phase 2+)* | `EXECUTION#<execution_id>` | `STATE` | `execution_id`, `grant_id`, `proposal_id`, `generation`, `context_digest`, `action_digest`, `status` (`CLAIMED`, `DRY_RUN_COMPLETED`, `EXECUTION_VERIFIED`, `EXECUTION_FAILED`, `OUTCOME_UNKNOWN`, `RECONCILIATION_PENDING`), `state_version` |

### 1.3 Entity Relationships & Access Patterns
- **1-to-1 Intake:** `EventIdempotency` and `Event` share `<scoped_event_key>` and bind the same `original_event_digest` and `current_attempt_id`.
- **1-to-1 Active Proposal per Attempt:** `Event.proposal_id` links to `Proposal`; `Proposal.bucket_name` and `Proposal.bucket_lock_generation` bind to `Reservation`.
- **1-to-1 Per-Bucket Mutual Exclusion:** `RESERVATION#<canonical_bucket_key>/LOCK` serializes all concurrent proposals and executions for a bucket.
- **Primary Access Patterns:** All state transitions, lost-response recoveries, and status queries (`get_status`, `get_event_for_proposal`, `get_reservation_status`, `get_decision_intent`) use strongly consistent `GetItem` (`ConsistentRead=True`) by exact `(PK, SK)`—requiring **zero** GSIs or table scans in Phase 1.

### 1.4 Hot-Partition Considerations
- `EVENT#<scoped_event_key>` and `PROPOSAL#<proposal_id>` distribute evenly across partitions due to unique event/UUID keys.
- `RESERVATION#<canonical_bucket_key>` concentrates writes for a single noisy S3 bucket onto one partition key. Because `T1`–`T12` serialize per-bucket state, only one active proposal/execution per bucket progresses at a time, naturally bounding write rate; duplicate `T0` events are rejected before touching `Reservation`.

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
  - Trusted runtime clock returns `estimate` and `epsilon` (`1.0s` candidate): `now_lower = estimate - epsilon`, `now_upper = estimate + epsilon`. Missing, non-finite, or unhealthy clock observations fail closed.
  - **Active claim/decision:** requires `now_upper < deadline`.
  - **Approval expiry (`T1E`):** requires `now_lower >= deadline`.
  - **Stale lease / expired reservation takeover (`T0` recovery / `T1`):** requires `now_lower > deadline`.
  - **Uncertainty overlap (`now_lower < deadline <= now_upper`):** both claim/decision and expiry/takeover fail closed.
- **Recovery & Stale-Worker Rejection:**
  - `recover_stale_event` updates `EVENT` only when `#st = :in_progress AND :now_lower > lease_expires_at AND attribute_not_exists(proposal_id) AND state_version = :exp_ver`, incrementing `lease_epoch` and `state_version` and installing a new `owner_token_hash`.
  - Any paused old worker attempting `complete_event_owned`, `fail_event_owned`, or `T1` fails `ConditionalCheckFailedException` and raises `PermissionError`.

---

## 4. Transaction Contracts

All transactions execute via DynamoDB `TransactWriteItems` with deterministic `ClientRequestToken` (first 32 hex chars of `H("iam03b-txn-v1", txn_type, operation_id, payload_digest, canonical_expected_version_map)`). **No two actions in a single transaction may target the same `(PK, SK)`.**

| Txn | Phase | Actions | Distinct Physical `(PK, SK)` Targets | Key Invariants |
|---|---|---:|---|---|
| **T0** | Phase 1 | **3** | `EVENT_IDEM/INTAKE` (`Put`), `EVENT/STATE` (`Put`), `AUDIT/OUTBOX` (`Put`) | Atomic intake + full JCS-canonicalized event audit payload. |
| **T1** | Phase 1 | **5** | `EVENT/STATE` (`Update`), `EVENT_IDEM/INTAKE` (`ConditionCheck`), `PROPOSAL/STATE` (`Put`), `RESERVATION/LOCK` (`Put` or `Update` takeover), `AUDIT/OUTBOX` (`Put`) | Takeover (`generation + 1`) is atomic inside `T1`; never a standalone `UpdateItem`. |
| **T2** | Phase 1 | **5** | `PROPOSAL/STATE` (`Update`), `RESERVATION/LOCK` (`ConditionCheck`), `DECISION/STATE` (`Put`), `AUDIT/OUTBOX` (`Put`), `POLICY/ACTIVE` (`ConditionCheck`) | Does **not** update `Event`; requires `now_upper < approval_deadline`. |
| **T4** | Phase 1 | **4** | `PROPOSAL/STATE` (`Update`), `RESERVATION/LOCK` (`ConditionCheck`), `DECISION/STATE` (`Put`), `AUDIT/OUTBOX` (`Put`) | Rejection intent; does **not** update `Event` or release `Reservation`. |
| **T1E** | Phase 1 | **5** | `PROPOSAL/STATE` (`Update`), `RESERVATION/LOCK` (`Update`), `GRANT/STATE` (`ConditionCheck` absent), `EXPIRY/STATE` (`Put`), `AUDIT/OUTBOX` (`Put`) | Transitions both `Proposal` and `Reservation` to `EXPIRY_AUDIT_PENDING`; requires `now_lower >= deadline`. |
| **T3 / T3F** | Phase 2+ | **9 / 8** | `Proposal`, `Decision`, `Reservation`, `Grant`, `AuditReceipt`, `Policy`, `AuditOutbox`, `IssuerTrustControl`, `AuditKeyTrustControl` | Deferred to Phase 2; `Grant` issuance/activation fails closed in Phase 1. |
| **T6** | Phase 2+ | **10** | `Grant`, `Proposal`, `Reservation`, `Execution`, 2×`AuditReceipt`, `Policy`, `AuditOutbox`, 2×`TrustControl` | Deferred to Phase 2; `consume_approval_grant()` fails closed in Phase 1. |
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
   - **A4** `ConditionCheck` `AUDIT_RECEIPT#<rej_aid>/VERIFIED`: `#st = :ver AND #aid = :rej_aid AND #et = :et AND #pd = :rej_pd AND #srv = :srv AND #pid = :pid AND #gen = :gen AND #ctx = :ctx_d` (`:et = {"S": "RejectionIntentReserved"}`).
   - **A5** `Put` `AUDIT#<release_audit_id>/OUTBOX` (`attribute_not_exists(PK)`).
   - **Uniqueness:** 5 unique `(PK, SK)` pairs: `RESERVATION`, `PROPOSAL`, `DECISION`, `AUDIT_RECEIPT#<rej_aid>`, `AUDIT#<release_audit_id>`.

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
   - **A4** `ConditionCheck` `AUDIT_RECEIPT#<rej_aid>/VERIFIED`: `#st = :ver AND #aid = :rej_aid AND #et = :rej_et AND #pd = :rej_pd AND #srv = :srv_rej AND #pid = :old_pid AND #gen = :old_gen AND #ctx = :ctx_d` (`:rej_et = {"S": "RejectionIntentReserved"}`).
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
  - `ConditionExpression`: `#st = :ver AND #aid = :raid AND #et = :rel_et AND #pd = :rpd AND #rid = :rid AND #srv = :srv_rel AND #pid = :pid AND #gen = :gen AND #ctx = :ctx_d` (`:rel_et = {"S": "ReservationReleaseRequested"}`).
- **Remaining `ConditionCheck` Actions & Uniqueness:**
  - `T12-R-V1` (5 actions): A1 + A2 + `T11-V1` A2–A4 (`PROPOSAL`, `EXPIRY`, `AUDIT_RECEIPT#<exp_aid>`). 5 unique `(PK, SK)` pairs.
  - `T12-R-V2` (6 actions): A1 + A2 + `T11-V2` A2–A5 (`PROPOSAL`, `DECISION`, `EXPIRY`, `AUDIT_RECEIPT#<exp_aid>`). 6 unique `(PK, SK)` pairs.
  - `T12-R-V3` (5 actions): A1 + A2 + `T11-V3` A2–A4 (`PROPOSAL`, `DECISION`, `AUDIT_RECEIPT#<rej_aid>`). 5 unique `(PK, SK)` pairs.
  - `T12-R-V4` (7 actions): A1 + A2 + `T11-V4` A2–A6 (`PROPOSAL`, `DECISION`, `GRANT`, `EXPIRY`, `AUDIT_RECEIPT#<gexp_aid>`). 7 unique `(PK, SK)` pairs.
  - `T12-R-V5` (7 actions): A1 + A2 + `T11-V5` A2–A6 (`PROPOSAL`, `DECISION`, `GRANT`, `REVOCATION`, `AUDIT_RECEIPT#<rev_aid>`). *(Excludes `GrantIssued` receipt per IAM-03B §§8/15.11/16.7.)* 7 unique `(PK, SK)` pairs.
  - `T12-R-V6` (7 actions): A1 + A2 + `T11-V6` A2–A6 (`PROPOSAL`, `DECISION`, `GRANT`, `EXECUTION`, `AUDIT_RECEIPT#<exec_aid>`). 7 unique `(PK, SK)` pairs.

The duplicate-key invariant for all 16 variants is:
```text
len(physical_actions) == len(set((PK, SK) for physical_actions))
```

At implementation, code and tests shall reject any mismatch; DynamoDB rejects duplicate item keys in
`TransactWriteItems`.

- **Conflicts, Retries & Lost Responses:**
  - `ClientRequestToken` covers DynamoDB's 10-minute service-side idempotency window; `attribute_not_exists(PK)` and `state_version` remain authoritative after that window.
  - On `TransactionCanceledException` or network timeout, perform strongly consistent `GetItem` reads across all deterministic keys:
    - All expected post-state versions and matching digests present → recover committed result (for `T0`, same execution recovers in-memory `owner_token` only if `owner_token_hash` matches; new processes receive `None` and wait for lease expiry).
    - All pre-state versions intact and `Put` keys absent → retry identical transaction with same `ClientRequestToken` and payload.
    - Mixed/conflicting state → fail closed as integrity incident.

---

## 5. Durable Audit Outbox

- **Atomic Recording:** Every state-creating/transitioning transaction (`T0`, `T1`, `T2`, `T4`, `T1E`, etc.) writes its `AUDIT#<audit_id>/OUTBOX` item inside the same `TransactWriteItems` call. An outbox failure aborts the state transition.
- **Canonical Payload & Digest:** `T0` persists the full JCS-canonicalized validated intake event + intake metadata; `audit_payload_digest = sha256(canonical_payload_bytes).hexdigest()`; `audit_id = hex(H("iam03b-audit-v1", event_type, object_id, decimal(state_version), audit_payload_digest))`.
- **Outbox Delivery & Retries:** A separate delivery worker reads `PENDING` outbox items and writes immutable bytes to the WORM audit sink (Phase 2+: S3 Object Lock) using `audit_id` as the sink idempotency key. Transient failures retry with exponential backoff + jitter; lost acknowledgements are resolved by querying the sink by `audit_id` and comparing `audit_payload_digest`.
- **Duplicate Delivery & Receipt Validation:** Identical `audit_id` + identical `audit_payload_digest` is idempotent; identical `audit_id` + different digest triggers a security quarantine alert. A separate receipt-verifier role independently verifies sink bytes/signatures and conditionally creates `AUDIT_RECEIPT#<audit_id>/VERIFIED` (`attribute_not_exists(PK)`).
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
  - Delivery worker: read `AuditOutbox` + append to sink; **no** write access to `AuditReceipt` or lifecycle items.
  - Receipt verifier: verify-only sink access + conditional `PutItem` (`attribute_not_exists(PK)`) on `AuditReceipt` only.
  - **Crucial IAM limit:** IAM policies authorize DynamoDB APIs but do **not** validate `ConditionExpression` correctness; transaction-building code is part of the trusted computing base.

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
| Audit Delivery | Outbox read/update and sink append only | `AUDIT#*` only |
| Receipt Verifier | Exact immutable AuditReceipt Put/transaction | `AUDIT_RECEIPT#*` only; no lifecycle/trust updates |
| Lifecycle Finalizer | T11/T12/T13F/TQF fixed variants | Exact terminal lifecycle, release and receipt keys |
| Revocation Service | T13 fixed variant | Exact Grant/Reservation/Proposal/Decision/Revocation/Outbox keys |
| Trust Quarantine | TQ fixed variant | Exact Issuer/Audit-Key trust-control version, TrustIncident, TrustPolicy and Outbox |

Every underlying action in `TransactWriteItems` shall require:

- the table/region/account resource;
- `dynamodb:EnclosingOperation = "TransactWriteItems"` for the underlying action;
- `dynamodb:LeadingKeys` matching the exact partition-key prefix or exact authorized runtime key;
- a positive action-specific allow (`PutItem`, `UpdateItem`, `DeleteItem`, or `ConditionCheckItem`);
- no direct call outside `TransactWriteItems`.

The T6 Execution Controller shall be authorized for exactly:

1. `UpdateItem` `GRANT#<grant_id>/STATE`.
2. `ConditionCheckItem` `PROPOSAL#<proposal_id>/STATE`.
3. `UpdateItem` `RESERVATION#<canonical_resource_key>/LOCK`.
4. `PutItem` `EXECUTION#<execution_id>/STATE`.
5. `ConditionCheckItem` exact Approval receipt.
6. `ConditionCheckItem` exact GrantIssued receipt.
7. `ConditionCheckItem` exact immutable Policy item.
8. `PutItem` exact claim AuditOutbox.
9. `ConditionCheckItem` exact Issuer trust-control version.
10. `ConditionCheckItem` exact Audit-Key trust-control version.

The role shall receive no T6 permission for an unrelated Decision, quarantine incident, revocation intent,
receipt namespace, or TrustControl version. Receipt permissions are `ConditionCheckItem` only unless the
separate Receipt Verifier creates an exact receipt.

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

1. **Clock authority & `epsilon` bound:** Runtime time source and measured uncertainty bound (`1.0s` candidate) for Lambda/Step Functions workers.
2. **Phase 2 WORM audit sink & key custody:** S3 Object Lock Compliance configuration, retention period, and independent emergency trust domain for `T13F`/`TQF`.
3. **Authenticated human approval service:** IdP/MFA integration and separation-of-duty policy for `T2`/`T4`.
4. **External S3 stale-worker boundary:** Mechanism selection and adversarial pause/resume verification prior to any `LIVE` enablement.
5. **Local test dependency:** Whether to use pure `unittest.mock` / local `TransactWriteItems` simulator only, or add `boto3`/`moto` to dev test dependencies.
6. **IAM implementation evidence:** Effective principal/action/LeadingKeys/EnclosingOperation policies, permission boundaries and SCPs remain unvalidated.
7. **Independent commit evidence:** The Transaction Witness transport and independent AWS transaction-evidence source remain unselected.
8. **Executable expression validation:** DynamoDB expression names, values, attribute types and branch-specific T11/T12-S/T12-R contracts require implementation-stage contract tests.
9. **Design blockers (`T5`, `T8E`, `T8N`, `T12-P`, `T12-A`):** Normative DynamoDB `ConditionExpression`/`UpdateExpression` tables for `T5` (rejection finalization, required upstream of `T11-V3`/`T12-R-V3` and racing `T12-S-V3`/`V4`), `T8E` (takeover creating `RecoveryRequest`, required upstream of `T12-S-V1..V4`), `T8N` (reacquisition consuming `T12-R` `RELEASED`), `T12-P`, and `T12-A` remain **INCOMPLETE / BLOCKED** in `DDB-01A` pending dedicated contract specification.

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
