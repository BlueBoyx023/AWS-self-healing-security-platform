# Documentation Inventory

Generated: 2026-12-27T04:47:38.761191+00:00

Total Markdown documents: 29

## Document Index

| Document | Size (bytes) | Review requirement |
|---|---:|---|
| `architecture/architecture.md` | 4341 | Standard |
| `docs/architecture/DDB-01A-durable-state-transactional-persistence-design.md` | 173266 | Standard |
| `docs/architecture/IAM-03A-authorization-and-durable-state.md` | 33433 | Standard |
| `docs/architecture/IAM-03A-implementation-status.md` | 2120 | Standard |
| `docs/architecture/IAM-03B-deployment-security-decisions.md` | 40616 | Standard |
| `docs/architecture/IAM-03B-v1.0.md` | 42556 | Standard |
| `docs/architecture/IAM-03B-v1.1.md` | 69285 | Standard |
| `docs/architecture/IAM-03B-v1.2.md` | 96201 | Standard |
| `docs/architecture/IAM-03B-v1.3.md` | 115637 | Standard |
| `docs/architecture/IAM-03B-v1.4.md` | 126482 | Standard |
| `docs/architecture/IAM-03B-v1.5.md` | 173230 | Standard |
| `docs/architecture/IAM-03B-v1.6.md` | 198635 | Standard |
| `docs/architecture/IAM-03B-v1.7.1.md` | 223980 | Standard |
| `docs/architecture/IAM-03B-v1.7.2-change-proposal.md` | 46173 | Standard |
| `docs/architecture/IAM-03B-v1.7.md` | 219670 | Standard |
| `docs/architecture/PHASE-2A.5-ARCHITECTURE-OWNER-DECISION-RECORD.md` | 3882 | Standard |
| `docs/devdoc-security.md` | 7587 | Human review required |
| `docs/README.md` | 1382 | Standard |
| `docs/RESUME_CHECKPOINT.md` | 16116 | Standard |
| `docs/security-design.md` | 8807 | Human review required |
| `docs/threat-model.md` | 6935 | Human review required |
| `lambda/remediation_engine/README.md` | 786 | Standard |
| `policies/README.md` | 757 | Standard |
| `PROJECT_STATUS.md` | 7103 | Standard |
| `README.md` | 13834 | Standard |
| `screenshots/README.md` | 2039 | Standard |
| `terraform/README.md` | 630 | Standard |
| `tests/README.md` | 1762 | Standard |
| `tests/test_plan.md` | 2860 | Standard |

## Document Headings

### `architecture/architecture.md`

- # System Architecture
- ## 1. Project Overview
- ## 2. Current Implementation Architecture
- ### Processing Workflow
- ### Implemented Components
- ## 3. Target AWS Architecture
- ## 4. Reference Multi-Account Architecture
- ## 5. Architecture Evolution
- ## 6. Architecture Status
- ## 7. DevDoc Documentation Assistant

### `docs/architecture/DDB-01A-durable-state-transactional-persistence-design.md`

- # DDB-01A — Durable State and Transactional Persistence Architecture
- ## 0. Current Repository Baseline vs. Proposed Architecture
- ## 1. Data Model
- ### 1.1 Single-Table vs. Multi-Table Decision
- ### 1.2 Primary Key Schema & Deterministic Identifiers
- ### 1.3 Entity Relationships & Access Patterns
- ### 1.4 Hot-Partition Considerations
- ### 1.5 Normative `Reservation` Lifecycle Transition Matrix (`B2B-2`)
- ### 1.6 `schema_version` & Schema Migration Contract (`B2B-4`)
- ## 2. Durable Idempotency
- ## 3. Lease Lifecycle
- ## 4. Transaction Contracts
- ### 4.1 Release and recovery transaction variants (`T11`, `T12-S`, `T12-R`)
- #### Common deterministic identifiers (`ClientRequestToken` & `AuditOutbox`)
- #### Common `T11` expressions (`Update` Reservation + `Put` Release AuditOutbox)
- #### `T11-V1` through `T11-V6` Complete Contracts
- #### `T12-S-V1` through `T12-S-V4` Complete Contracts (`RCV` = Recovery `state_version`; `RV` = bound old Reservation `state_version`; no `RESERVATION` access)
- #### `T12-R-V1` through `T12-R-V6` Complete Contracts (`RELEASE_AUDIT_PENDING` → `RELEASED`)
- ### 4.2 T5 — Rejection Finalization Contract (4 Actions — Policy B)
- #### Deterministic Identifiers, Canonicalization & `ClientRequestToken`
- #### Action-by-Action `TransactWriteItems` Contract (4 Distinct Physical Keys)
- #### Cryptographic Evidence, Verification Profile & Atomic Trust-Revocation Fence (Policy B)
- ### 4.3 T8E — Authorized Early Recovery and Takeover Contract (11 / 14 Actions)
- #### Action Counts & Alt 1 Reconciliation
- #### Deterministic Identifiers, Execution Identity & `ClientRequestToken`
- #### Ordered `TransactWriteItems` Actions (All `(PK, SK)` Targets Distinct)
- #### Races, Lost-Response Recovery & Stale-Worker Fencing
- ### 4.4 T8N — Normal Reacquisition After Terminal Release Contract (10 / 13 Actions)
- #### Action Counts & Path Structure (`V1`–`V6`)
- #### Deterministic Identifiers, Retry Conditions & `ClientRequestToken`
- #### Ordered `TransactWriteItems` Actions (All `(PK, SK)` Targets Distinct)
- #### Races & Lost-Response Recovery
- ### 4.5 T12-P — Proposal Creation / Normal Expiry Finalization Contract (4 / 5 Actions)
- #### Variants & Action Counts
- #### Deterministic Identifiers, Canonicalization & `ClientRequestToken`
- #### Ordered `TransactWriteItems` Actions (All `(PK, SK)` Targets Distinct)
- #### Races, Fail-Closed Hold & Lost-Response Recovery
- ### 4.6 T12-A — Approval Expiry Finalization Contract (7 Actions)
- #### D1 TrustControl & Action Count
- #### D2 Finalization Identity & `ClientRequestToken`
- #### Ordered `TransactWriteItems` Actions (All 7 `(PK, SK)` Targets Distinct)
- #### Recovery, Concurrency & Idempotency
- ### 4.7 B7 Alternative C — Emergency Quarantine-Release Contract (`T11Q` → `T12-RQ` → `T8N-Q`)
- #### Approved Architecture & Witness/Gateway Trust Boundary (Approach B)
- #### Deterministic Identifiers & `ClientRequestToken`
- #### Enumerated Action Inventories (`V1`–`V6`, All `(PK, SK)` Targets Distinct)
- #### Races & Lost-Response Recovery
- ### 4.8 `T1`, `T3`, `T3F`, and `T6` Complete Action Matrices & Recovery Contracts
- #### A. `T1` — Initial Proposal Creation (6 Actions, Initial-Only)
- #### B. `T3` — Approval Confirmation & Grant Creation (9 Actions)
- #### C. `T3F` — Grant Availability Finalization (8 Actions) & Recovery Contract
- #### D. `T6` — Atomic Grant Consumption & Execution Creation (11 Actions) & Recovery Contract
- ### 4.9 `T7`, `T12-G`, `T13`, `T13F`, `TQ`, and `TQF` Action Matrices (`B2B-1` / `B2B-4`)
- #### A. `T7` — Grant Expiry Intent (9 Actions)
- #### B. `T12-G` — Grant Expiry Finalization (8 Actions)
- #### C. `T13` — Emergency Grant Revocation (7 Actions; Clock-Independent)
- #### D. `T13F` — Revocation Finalization (7 Actions; Clock-Independent)
- #### E. `TQ` (4 Actions) & `TQF` (3 Actions) — Pre-`T3F` Trust Quarantine
- ## 5. Durable Audit Outbox
- ### 5.1 Independent transaction witness
- ## 6. Crash and Recovery Semantics
- ## 7. External S3 Operation Boundaries
- ## 8. Security Architecture
- ### 8.1 Effective IAM and principal separation
- ## 9. Migration Strategy
- ## 10. Open Decisions & Dependencies
- ## 11. DDB-01A Design-Completion Status

### `docs/architecture/IAM-03A-authorization-and-durable-state.md`

- # IAM-03A — Authorization and Durable State Design
- ## 1. Approved architecture baseline
- ## 2. Existing repository behavior
- ## 3. Authorization and grant design
- ### 3.1 Trust and identity model
- ### 3.2 Independent authorization decision
- ### 3.3 Enforcement categories
- ## 4. Event identity and replay protection
- ## 5. DynamoDB data model
- ### 5.1 Candidate table and keys
- ### 5.2 Record attributes
- ## 6. Transaction specifications
- ### 6.1 Initial claim, lock acquisition, and grant creation
- ### 6.2 Duplicate event handling
- ### 6.3 Grant consumption
- ### 6.4 Lease renewal
- ### 6.5 Expired lease takeover and fencing
- ### 6.6 Remediation completion
- ### 6.7 Verification evidence, authoritative `VERIFIED`, and lock release
- ### 6.8 Lock release after terminal failure
- ## 7. `VERIFIED` authorization boundary
- ## 8. Component-level DynamoDB permission derivation
- ## 9. Bucket-lock lifecycle
- ## 10. Fencing and S3 safety
- ## 11. Retry and recovery semantics
- ## 12. Failure and recovery matrix
- ## 13. Security test matrix
- ## 14. Implementation security gates and open decisions
- ## 15. Implementation dependencies

### `docs/architecture/IAM-03A-implementation-status.md`

- # IAM-03A Implementation Status
- ## Current implementation
- ## Approved architecture decisions
- ## Planned, not implemented

### `docs/architecture/IAM-03B-deployment-security-decisions.md`

- # IAM-03B Deployment Security Decisions
- ## 1. Current baseline and decision summary
- ## 2. Decision register and approval record
- ## 3. Trusted clock and time integrity
- ### 3.1 Authority and time model
- ### 3.2 Skew bound and interval decisions
- ### 3.3 Degraded clock and recovery
- ### 3.4 Clock acceptance evidence
- ## 4. IAM enforcement and trusted transaction code
- ### 4.1 Transaction entry points
- ### 4.2 Principal separation
- ### 4.3 IAM and application enforcement
- ### 4.4 Trusted-code and deployment integrity
- ### 4.5 IAM acceptance evidence
- ## 5. Audit infrastructure and cryptographic trust
- ### 5.1 Sink alternatives and recommendation
- ### 5.2 Retention, durability and outage
- ### 5.3 Receipt contract and trust
- ### 5.4 Audit acceptance evidence
- ## 6. Lifecycle operations, retries and escalation
- ### 6.1 Ownership and scheduling
- ### 6.2 Retry and quarantine policy
- ### 6.3 Monitoring and escalation
- ### 6.4 Lifecycle acceptance evidence
- ## 7. External S3 authorization boundary and stale-worker risk
- ### 7.1 Threat model and hard limit
- ### 7.2 Candidate evaluation (none selected)
- ### 7.3 Required LIVE properties and acceptance gate
- ## 8. Cross-area acceptance and traceability
- ## 9. Unresolved decisions and dependencies
- ## 10. Relationship to v1.4 and implementation status
- ## References

### `docs/architecture/IAM-03B-v1.0.md`

- # IAM-03B — Consolidated Architecture Specification v1.0
- ## 1. Scope and current implementation boundary
- ## 2. Copilot finding-to-correction matrix
- ## 3. Authoritative records and canonical authorization context
- ### 3.1 Record authority
- ### 3.2 Immutable execution context
- ## 4. Data model
- ## 5. State machines
- ### 5.1 Proposal and decision lifecycle
- ### 5.2 Grant and reservation lifecycle
- ### 5.3 Execution lifecycle
- ## 6. Time and deadline semantics
- ## 7. Audit receipt contract
- ## 8. Transaction specification T0–T12
- ### T0 — Event intake and idempotency claim
- ### T1 — Initial proposal creation
- ### T1F — Finalize proposal-creation audit
- ### T1X — Expiry intent for unfinalized proposal creation
- ### T2 — Reserve authenticated approval intent
- ### T3 — Finalize approval and create exactly one grant
- ### T3X — Fence approval that reaches deadline before finalization
- ### T4 — Reserve authenticated rejection intent
- ### T5 — Finalize rejection
- ### T6 — Atomic grant consumption and Execution creation
- ### T6F — Authorize execution after claim audit
- ### T7 — Fence an expired, unclaimed grant
- ### T8N — Normal reacquisition after terminal release
- ### T8E — Authorized early recovery and takeover
- ### T9I — Persist and audit action intent before external dispatch
- ### T9F — Enable one dispatch after action-intent audit
- ### T9C — Claim the single dispatch
- ### T10 — Record and finalize outcome
- ### T11 — Release reservation after audited terminal result
- ### T12 — Audit-gated finalizers
- ## 9. Crash and concurrency recovery matrix
- ## 10. Acceptance tests
- ### Authorization and context
- ### T0 and T1
- ### Approval, rejection and expiry
- ### T6/T7 and grant
- ### T8, T11, T12
- ### Dispatch and execution recovery
- ## 11. Remaining architectural decisions
- ## 12. State and transaction consistency review
- ## 13. Concurrency and external-side-effect review

### `docs/architecture/IAM-03B-v1.1.md`

- # IAM-03B — Consolidated Architecture Specification v1.1
- ## 1. Scope and current implementation boundary
- ## 2. Copilot finding-to-correction matrix
- ## 3. Authoritative records and canonical authorization context
- ### 3.1 Record authority
- ### 3.2 Immutable execution context
- ## 4. Data model
- ## 5. State machines
- ### 5.1 Proposal and decision lifecycle
- ### 5.2 Grant and reservation lifecycle
- ### 5.3 Execution lifecycle
- ## 6. Time and deadline semantics
- ## 7. Audit receipt contract
- ## 8. Transaction specification T0–T12
- ### T0 — Event intake and idempotency claim
- ### T1 — Initial proposal creation
- ### T1F — Finalize proposal-creation audit
- ### T1X — Expiry intent for unfinalized proposal creation
- ### T2 — Reserve authenticated approval intent
- ### T3 — Finalize approval and create exactly one grant
- ### T3X — Fence approval that reaches deadline before finalization
- ### T4 — Reserve authenticated rejection intent
- ### T5 — Finalize rejection
- ### T6 — Atomic grant consumption and Execution creation
- ### T6F — Authorize execution after claim audit
- ### T7 — Fence an expired, unclaimed grant
- ### T8N — Normal reacquisition after terminal release
- ### T8E — Authorized early recovery and takeover
- ### T9I — Persist and audit action intent before external dispatch
- ### T9F — Enable one dispatch after action-intent audit
- ### T9C — Claim the single dispatch
- ### T9CF — Finalize the audited dispatch claim
- ### T10 — Record and finalize outcome
- ### T11 — Release reservation after audited terminal result
- ### T12 — Audit-gated finalizers
- ## 9. Crash and concurrency recovery matrix
- ## 10. Acceptance tests
- ### Authorization and context
- ### T0 and T1
- ### Approval, rejection and expiry
- ### T6/T7 and grant
- ### T8, T11, T12
- ### Dispatch and execution recovery
- ## 11. Remaining architectural decisions
- ## 12. State and transaction consistency review
- ## 13. Concurrency and external-side-effect review
- ## 14. v1.1 correction matrix

### `docs/architecture/IAM-03B-v1.2.md`

- # IAM-03B — Consolidated Architecture Specification v1.2
- ## 1. Scope and current implementation boundary
- ## 2. Copilot finding-to-correction matrix
- ## 3. Authoritative records and canonical authorization context
- ### 3.1 Record authority
- ### 3.2 Immutable execution context
- ## 4. Data model
- ## 5. State machines
- ### 5.1 Proposal and decision lifecycle
- ### 5.2 Grant and reservation lifecycle
- ### 5.3 Execution lifecycle
- ## 6. Time and deadline semantics
- ## 7. Audit receipt contract
- ## 8. Transaction specification T0–T12
- ### T0 — Event intake and idempotency claim
- ### T1 — Initial proposal creation
- ### T1F — Finalize proposal-creation audit
- ### T1X — Expiry intent for unfinalized proposal creation
- ### T1E — Normal expiry intent for a pending proposal
- ### T2 — Reserve authenticated approval intent
- ### T3 — Finalize approval and create exactly one grant
- ### T3X — Fence approval that reaches deadline before finalization
- ### T4 — Reserve authenticated rejection intent
- ### T5 — Finalize rejection
- ### T6 — Atomic grant consumption and Execution creation
- ### T6F — Authorize execution after claim audit
- ### T7 — Fence an expired, unclaimed grant
- ### T8N — Normal reacquisition after terminal release
- ### T8E — Authorized early recovery and takeover
- ### T9I — Persist and audit action intent before external dispatch
- ### T9F — Enable one dispatch after action-intent audit
- ### T9C — Claim the single dispatch
- ### T9CF — Finalize the audited dispatch claim
- ### T10 — Record and finalize outcome
- ### T11 — Release reservation after audited terminal result
- ### T12 — Audit-gated finalizers
- ## 9. Crash and concurrency recovery matrix
- ## 10. Acceptance tests
- ### Authorization and context
- ### T0 and T1
- ### Approval, rejection and expiry
- ### T6/T7 and grant
- ### T8, T11, T12
- ### Dispatch and execution recovery
- ## 11. Remaining architectural decisions
- ## 12. State and transaction consistency review
- ## 13. Concurrency and external-side-effect review
- ## 14. Version correction matrices
- ### 14.1 v1.1 corrections preserved
- ### 14.2 v1.2 corrections

### `docs/architecture/IAM-03B-v1.3.md`

- # IAM-03B — Consolidated Architecture Specification v1.3
- ## 1. Scope and current implementation boundary
- ## 2. Copilot finding-to-correction matrix
- ## 3. Authoritative records and canonical authorization context
- ### 3.1 Record authority
- ### 3.2 Immutable execution context
- ## 4. Data model
- ## 5. State machines
- ### 5.1 Proposal and decision lifecycle
- ### 5.2 Grant and reservation lifecycle
- ### 5.3 Execution lifecycle
- ## 6. Time and deadline semantics
- ## 7. Audit receipt contract
- ## 8. Transaction specification T0–T12
- ### T0 — Event intake and idempotency claim
- ### T1 — Initial proposal creation
- ### T1F — Finalize proposal-creation audit
- ### T1X — Expiry intent for unfinalized proposal creation
- ### T1E — Normal expiry intent for a pending proposal
- ### T2 — Reserve authenticated approval intent
- ### T3 — Finalize approval and create exactly one grant
- ### T3X — Fence approval that reaches deadline before finalization
- ### T4 — Reserve authenticated rejection intent
- ### T5 — Finalize rejection
- ### T6 — Atomic grant consumption and Execution creation
- ### T6F — Authorize execution after claim audit
- ### T7 — Fence an expired, unclaimed grant
- ### T8N — Normal reacquisition after terminal release
- ### T8E — Authorized early recovery and takeover
- ### T9I — Persist and audit action intent before external dispatch
- ### T9F — Enable one dispatch after action-intent audit
- ### T9C — Claim the single dispatch
- ### T9CF — Finalize the audited dispatch claim
- ### T10 — Record and finalize outcome
- ### T11 — Release reservation after audited terminal result
- ### T12 — Audit-gated finalizers
- ## 9. Crash and concurrency recovery matrix
- ## 10. Acceptance tests
- ### Authorization and context
- ### T0 and T1
- ### Approval, rejection and expiry
- ### T6/T7 and grant
- ### T8, T11, T12
- ### Dispatch and execution recovery
- ## 11. Remaining architectural decisions
- ## 12. State and transaction consistency review
- ## 13. Concurrency and external-side-effect review
- ## 14. Version correction matrices
- ### 14.1 v1.1 corrections preserved
- ### 14.2 v1.2 corrections
- ### 14.3 v1.3 review corrections

### `docs/architecture/IAM-03B-v1.4.md`

- # IAM-03B - Consolidated Architecture Specification v1.4
- ## Change history
- ## 1. Scope and current implementation boundary
- ## 2. Copilot finding-to-correction matrix
- ## 3. Authoritative records and canonical authorization context
- ### 3.1 Record authority
- ### 3.2 Immutable execution context
- ## 4. Data model
- ## 5. State machines
- ### 5.1 Proposal and decision lifecycle
- ### 5.2 Grant and reservation lifecycle
- ### 5.3 Execution lifecycle
- ## 6. Time and deadline semantics
- ## 7. Audit receipt contract
- ## 8. Transaction specification T0–T12
- ### T0 — Event intake and idempotency claim
- ### T1 — Initial proposal creation
- ### T1F — Finalize proposal-creation audit
- ### T1X — Expiry intent for unfinalized proposal creation
- ### T1E — Normal expiry intent for a pending proposal
- ### T2 - Reserve authenticated approval intent
- ### T3 - Confirm approval and create non-consumable Grant
- ### T3F - Finalize Grant availability
- ### T3X — Fence approval that reaches deadline before finalization
- ### T4 — Reserve authenticated rejection intent
- ### T5 — Finalize rejection
- ### T6 - Atomic one-use Grant consumption and Execution creation
- ### T6F — Authorize execution after claim audit
- ### T7 - Fence expired, unclaimed Grant
- ### T8N — Normal reacquisition after terminal release
- ### T8E — Authorized early recovery and takeover
- ### T9I — Persist and audit action intent before external dispatch
- ### T9F — Enable one dispatch after action-intent audit
- ### T9C — Claim the single dispatch
- ### T9CF — Finalize the audited dispatch claim
- ### T10 — Record and finalize outcome
- ### T11 — Release reservation after audited terminal result
- ### T12 — Audit-gated finalizers
- ## 9. Crash and concurrency recovery matrix
- ## 10. Acceptance tests
- ### Authorization and context
- ### T0 and T1
- ### Approval, rejection and expiry
- ### T6/T7 and grant
- ### T8, T11, T12
- ### Dispatch and execution recovery
- ## 11. Remaining architectural decisions
- ## 12. State and transaction consistency review
- ## 13. Concurrency and external-side-effect review
- ## 14. Version correction matrices
- ### 14.1 v1.1 corrections preserved
- ### 14.2 v1.2 corrections
- ### 14.3 v1.3 review corrections
- ## 15. Grant issuance, expiry, authority and recovery - normative specification
- ### 15.1 Grant lifecycle state machine
- ### 15.2 R1 - grant window expires before decision deadline
- ### 15.3 R3 - approval binds immutable TTL policy
- ### 15.4 T2 - approval-intent transaction (5 actions)
- ### 15.5 T3 - approval confirmation and Grant creation (7 actions)
- ### 15.6 GrantIssued event and verifier
- ### 15.7 T3F - Grant availability finalization (6 actions)
- ### 15.8 R1 - T3X and lifecycle recovery
- ### 15.9 T6 - atomic one-use consumption (8 actions)
- ### 15.10 T7 - Grant expiry (7 actions)
- ### 15.11 T8N/T8E, T11 and finalizer ordering
- ### 15.12 T12-G exact finalization (6 actions)
- ### 15.13 Recovery matrix and acceptance criteria
- ### 15.14 Action-count register and R1-R5 traceability
- ### 15.15 Service principals, permissions and trust boundaries
- ### 15.16 LIVE gate

### `docs/architecture/IAM-03B-v1.5.md`

- # IAM-03B - Consolidated Security Architecture Specification v1.5
- ## Change history
- ## 1. Scope and current implementation boundary
- ## 2. Copilot finding-to-correction matrix
- ## 3. Authoritative records and canonical authorization context
- ### 3.1 Record authority
- ### 3.2 Immutable execution context
- ## 4. Data model
- ## 5. State machines
- ### 5.1 Proposal and decision lifecycle
- ### 5.2 Grant and reservation lifecycle
- ### 5.3 Execution lifecycle
- ## 6. Time and deadline semantics
- ## 7. Audit receipt contract
- ## 8. Transaction specification T0–T12
- ### T0 — Event intake and idempotency claim
- ### T1 — Initial proposal creation
- ### T1F — Finalize proposal-creation audit
- ### T1X — Expiry intent for unfinalized proposal creation
- ### T1E — Normal expiry intent for a pending proposal
- ### T2 - Reserve authenticated approval intent
- ### T3 - Confirm approval and create non-consumable Grant
- ### T3F - Finalize Grant availability
- ### T3X — Fence approval that reaches deadline before finalization
- ### T4 — Reserve authenticated rejection intent
- ### T5 — Finalize rejection
- ### T6 - Atomic one-use Grant consumption and Execution creation
- ### T6F — Authorize execution after claim audit
- ### T7 - Fence expired, unclaimed Grant
- ### T8N — Normal reacquisition after terminal release
- ### T8E — Authorized early recovery and takeover
- ### T9I — Persist and audit action intent before external dispatch
- ### T9F — Enable one dispatch after action-intent audit
- ### T9C — Claim the single dispatch
- ### T9CF — Finalize the audited dispatch claim
- ### T10 — Record and finalize outcome
- ### T11 — Release reservation after audited terminal result
- ### T12 — Audit-gated finalizers
- ## 9. Crash and concurrency recovery matrix
- ## 10. Acceptance tests
- ### Authorization and context
- ### T0 and T1
- ### Approval, rejection and expiry
- ### T6/T7 and grant
- ### T8, T11, T12
- ### Grant revocation
- ### Dispatch and execution recovery
- ## 11. Remaining architectural decisions
- ## 12. State and transaction consistency review
- ## 13. Concurrency and external-side-effect review
- ## 14. Version correction matrices
- ### 14.1 v1.1 corrections preserved
- ### 14.2 v1.2 corrections
- ### 14.3 v1.3 review corrections
- ## 15. Grant issuance, expiry, authority and recovery - normative specification
- ### 15.1 Grant lifecycle state machine
- ### 15.2 R1 - grant window expires before decision deadline
- ### 15.3 R3 - approval binds immutable TTL policy
- ### 15.4 T2 - approval-intent transaction (5 actions)
- ### 15.5 T3 - approval confirmation and Grant creation (7 actions)
- ### 15.6 GrantIssued event and verifier
- ### 15.7 T3F - Grant availability finalization (6 actions)
- ### 15.8 R1 - T3X and lifecycle recovery
- ### 15.9 T6 - atomic one-use consumption (8 actions)
- ### 15.10 T7 - Grant expiry (7 actions)
- ### 15.11 T8N/T8E, T11 and finalizer ordering
- ### 15.12 T12-G exact finalization (6 actions)
- ### 15.13 Recovery matrix and acceptance criteria
- ### 15.14 Action-count register and R1-R7 traceability
- ### 15.15 Service principals, permissions and trust boundaries
- ### 15.16 LIVE gate
- ## 16. Post-availability Grant revocation
- ### 16.1 Revocation triggers and authority
- ### 16.2 Revocation states and invariants
- ### 16.3 T13 - authorized revocation intent and immediate fence (7 actions)
- ### 16.4 GrantRevoked event and receipt verification
- ### 16.5 T13F - audit-gated revocation finalization (7 actions)
- ### 16.6 T13/T13F races, expiry and consumed Grants
- ### 16.7 Revocation release, retry and recovery
- ## 17. Deployment security decisions
- ### 17.1 Clock authority, uncertainty and degraded operation
- ### 17.2 IAM enforcement and trusted transaction code
- ### 17.3 Audit sink, WORM, receipt format and key custody
- ### 17.4 Lifecycle scheduling, bounded retries and escalation
- ### 17.5 External S3 authorization boundary and LIVE gate
- ## 18. Cross-reference and action-count register
- ## 19. Unresolved decisions and dependencies
- ## 20. Status and implementation boundary

### `docs/architecture/IAM-03B-v1.6.md`

- # IAM-03B - Consolidated Security Architecture Specification v1.5
- ## Change history
- ## 1. Scope and current implementation boundary
- ## 2. Copilot finding-to-correction matrix
- ## 3. Authoritative records and canonical authorization context
- ### 3.1 Record authority
- ### 3.2 Immutable execution context
- ## 4. Data model
- ## 5. State machines
- ### 5.1 Proposal and decision lifecycle
- ### 5.2 Grant and reservation lifecycle
- ### 5.3 Execution lifecycle
- ## 6. Time and deadline semantics
- ## 7. Audit receipt contract
- ## 8. Transaction specification T0–T12
- ### T0 — Event intake and idempotency claim
- ### T1 — Initial proposal creation
- ### T1F — Finalize proposal-creation audit
- ### T1X — Expiry intent for unfinalized proposal creation
- ### T1E — Normal expiry intent for a pending proposal
- ### T2 - Reserve authenticated approval intent
- ### T3 - Confirm approval and create non-consumable Grant
- ### T3F - Finalize Grant availability
- ### T3X — Fence approval that reaches deadline before finalization
- ### T4 — Reserve authenticated rejection intent
- ### T5 — Finalize rejection
- ### T6 - Atomic one-use Grant consumption and Execution creation
- ### T6F — Authorize execution after claim audit
- ### T7 - Fence expired, unclaimed Grant
- ### T8N — Normal reacquisition after terminal release
- ### T8E — Authorized early recovery and takeover
- ### T9I — Persist and audit action intent before external dispatch
- ### T9F — Enable one dispatch after action-intent audit
- ### T9C — Claim the single dispatch
- ### T9CF — Finalize the audited dispatch claim
- ### T10 — Record and finalize outcome
- ### T11 — Release reservation after audited terminal result
- ### T12 — Audit-gated finalizers
- ## 9. Crash and concurrency recovery matrix
- ## 10. Acceptance tests
- ### Authorization and context
- ### T0 and T1
- ### Approval, rejection and expiry
- ### T6/T7 and grant
- ### T8, T11, T12
- ### Grant revocation
- ### Dispatch and execution recovery
- ## 11. Remaining architectural decisions
- ## 12. State and transaction consistency review
- ## 13. Concurrency and external-side-effect review
- ## 14. Version correction matrices
- ### 14.1 v1.1 corrections preserved
- ### 14.2 v1.2 corrections
- ### 14.3 v1.3 review corrections
- ## 15. Grant issuance, expiry, authority and recovery - normative specification
- ### 15.1 Grant lifecycle state machine
- ### 15.2 R1 - grant window expires before decision deadline
- ### 15.3 R3 - approval binds immutable TTL policy
- ### 15.4 T2 - approval-intent transaction (5 actions)
- ### 15.5 T3 - approval confirmation and Grant creation (9 actions)
- ### 15.6 GrantIssued event and verifier
- ### 15.7 T3F - Grant availability finalization (8 actions)
- ### 15.8 R1 - T3X and lifecycle recovery
- ### 15.9 T6 - atomic one-use consumption (8 actions)
- ### 15.10 T7 - Grant expiry (9 actions)
- ### 15.11 T8N/T8E, T11 and finalizer ordering
- ### 15.12 T12-G exact finalization (8 actions)
- ### 15.13 Recovery matrix and acceptance criteria
- ### 15.14 Action-count register and R1-R11 traceability
- ### 15.15 Service principals, permissions and trust boundaries
- ### 15.16 LIVE gate
- ## 16. Post-availability Grant revocation
- ### 16.1 Revocation triggers and authority
- ### 16.2 Revocation states and invariants
- ### 16.3 T13 - authorized revocation intent and immediate fence (7 actions; no trusted-clock prerequisite)
- ### 16.4 GrantRevoked event and receipt verification
- ### 16.5 T13F - audit-gated revocation finalization (7 actions; clock-health independent)
- ### 16.6 T13/T13F races, expiry and consumed Grants
- ### 16.7 Revocation release, retry and recovery
- ### 16.8 Pre-T3F issuer/audit-key quarantine (TQ/TQF)
- #### TQ — quarantine trust version and immediately fence T3/T3F (4 actions)
- #### TQF — audit-gate terminal quarantine (3 actions)
- #### Pending Grant, historical evidence and recovery
- ## 17. Deployment security decisions
- ### 17.1 Clock authority, uncertainty and degraded operation
- ### 17.2 IAM enforcement and trusted transaction code
- ### 17.3 Audit sink, WORM, receipt format and key custody
- ### 17.4 Lifecycle scheduling, bounded retries and escalation
- ### 17.5 External S3 authorization boundary and LIVE gate
- ## 18. Cross-reference and action-count register
- ## 19. Unresolved decisions and dependencies
- ## 20. Status and implementation boundary

### `docs/architecture/IAM-03B-v1.7.1.md`

- # IAM-03B - Consolidated Security Architecture Specification v1.7.1
- ## Change history
- ## 1. Scope and current implementation boundary
- ## 2. Copilot finding-to-correction matrix
- ## 3. Authoritative records and canonical authorization context
- ### 3.1 Record authority
- ### 3.2 Immutable execution context
- ## 4. Data model
- ## 5. State machines
- ### 5.1 Proposal and decision lifecycle
- ### 5.2 Grant and reservation lifecycle
- ### 5.3 Execution lifecycle
- ## 6. Time and deadline semantics
- ## 7. Audit receipt contract
- ## 8. Transaction specification T0–T12
- ### T0 — Event intake and idempotency claim
- ### T1 — Initial proposal creation
- ### T1F — Finalize proposal-creation audit
- ### T1X — Expiry intent for unfinalized proposal creation
- ### T1E — Normal expiry intent for a pending proposal
- ### T2 - Reserve authenticated approval intent
- ### T3 - Confirm approval and create non-consumable Grant
- ### T3F - Finalize Grant availability
- ### T3X — Fence approval that reaches deadline before finalization
- ### T4 — Reserve authenticated rejection intent
- ### T5 — Finalize rejection
- ### T6 - Atomic one-use Grant consumption and Execution creation
- ### T6F — Authorize execution after claim audit
- ### T7 - Fence expired, unclaimed Grant
- ### T8N — Normal reacquisition after terminal release
- ### T8E — Authorized early recovery and takeover
- ### T9I — Persist and audit action intent before external dispatch
- ### T9F — Enable one dispatch after action-intent audit
- ### T9C — Claim the single dispatch
- ### T9CF — Finalize the audited dispatch claim
- ### T10 — Record and finalize outcome
- ### T11 — Release reservation after audited terminal result
- ### T12 — Audit-gated finalizers
- ## 9. Crash and concurrency recovery matrix
- ## 10. Acceptance tests
- ### Authorization and context
- ### T0 and T1
- ### Approval, rejection and expiry
- ### T6/T7 and grant
- ### T8, T11, T12
- ### Grant revocation
- ### Dispatch and execution recovery
- ## 11. Remaining architectural decisions
- ## 12. State and transaction consistency review
- ## 13. Concurrency and external-side-effect review
- ## 14. Version correction matrices
- ### 14.1 v1.1 corrections preserved
- ### 14.2 v1.2 corrections
- ### 14.3 v1.3 review corrections
- ## 15. Grant issuance, expiry, authority and recovery - normative specification
- ### 15.1 Grant lifecycle state machine
- ### 15.2 R1 - grant window expires before decision deadline
- ### 15.3 R3 - approval binds immutable TTL policy
- ### 15.4 T2 - approval-intent transaction (5 actions)
- ### 15.5 T3 - approval confirmation and Grant creation (9 actions)
- ### 15.6 GrantIssued event and verifier
- ### 15.7 T3F - Grant availability finalization (8 actions)
- ### 15.8 R1 - T3X and lifecycle recovery
- ### 15.9 T6 - atomic one-use consumption (10 actions)
- ### 15.10 T7 - Grant expiry (9 actions)
- ### 15.11 T8N/T8E, T11 and finalizer ordering
- ### 15.12 T12-G exact finalization (8 actions)
- ### 15.13 Recovery matrix and acceptance criteria
- ### 15.14 Action-count register and R1-R17 traceability
- ### 15.15 Service principals, permissions and trust boundaries
- ### 15.16 LIVE gate
- ## 16. Post-availability Grant revocation
- ### 16.1 Revocation triggers and authority
- ### 16.2 Revocation states and invariants
- ### 16.3 T13 - authorized revocation intent and immediate fence (7 actions; no trusted-clock prerequisite)
- ### 16.4 GrantRevoked event and receipt verification
- ### 16.5 T13F - audit-gated revocation finalization (7 actions; clock-health independent)
- ### 16.6 T13/T13F races, expiry and consumed Grants
- ### 16.7 Revocation release, retry and recovery
- ### 16.8 Pre-T3F issuer/audit-key quarantine (TQ/TQF)
- #### TQ — quarantine trust version and immediately fence T3/T3F (4 actions)
- #### TQF — audit-gate terminal quarantine (3 actions)
- #### Pending Grant, historical evidence and recovery
- #### R13 race and recovery matrix
- ## 17. Deployment security decisions
- ### 17.1 Clock authority, uncertainty and degraded operation
- ### 17.2 IAM enforcement and trusted transaction code
- ### 17.3 Audit sink, WORM, receipt format and key custody
- ### 17.4 Lifecycle scheduling, bounded retries and escalation
- ### 17.5 External S3 authorization boundary and LIVE gate
- ## 18. Cross-reference and action-count register
- ### 18.1 Required adversarial outcome matrix (R12-R16)
- ## 19. Unresolved decisions and dependencies
- ## 20. Status and implementation boundary

### `docs/architecture/IAM-03B-v1.7.2-change-proposal.md`

- # IAM-03B v1.7.2 — Normative Change Proposal (Policy B: Sticky Finalized Rejection & Release-Key Trust)
- ## 1. Executive Summary
- ## 2. Exact Normative Transaction Definitions
- ### 2.1 `T5` — Rejection Finalization (4 Distinct Actions)
- ### 2.2 `T11-V3` — Rejection Reservation Release Intent (5 Distinct Actions — Unchanged Count)
- ### 2.3 `T12-R-V3` — Rejection Reservation Release Finalization (6 Distinct Actions)
- ### 2.4 Canonicalization & Deterministic Test Vectors
- #### Vector 1 — `T5` (`variant_id = "T5"`)
- #### Vector 2 — `T12-R-V3` (`variant_id = "T12-R-V3"`)
- ### 2.5 `T8E` — Authorized Early Recovery and Takeover (`11 / 14` Actions — Approved Phase 3A & 7G.4-R2 Design Decisions)
- ### 2.6 `T8N` — Normal Reacquisition After Terminal Release (`10 / 13` Actions — Approved Phase 4A & 7G.4-R2 Design Decisions)
- ### 2.7 `T12-P` — Proposal Creation / Normal Expiry Finalization (`4 / 5` Actions — Approved Phase 5A Design Decisions)
- ### 2.8 `T12-A` — Approval Expiry Finalization (`7` Actions — Approved Phase 6A/6B Design Decisions)
- ### 2.9 `B7` Alternative C — Emergency Quarantine-Release (`T11Q` → `T12-RQ` → `T8N-Q` — Approved Phase 7 Design Decisions)
- ### 2.10 Phase 7G.4-R2 Contracts (`T1`, `T3`/`T3F`, `T6`, `PolicyVersion`, RFC 8785 JCS — Approved Design Decisions)
- ### 2.11 Phase 2A.5 Architecture Owner Decisions (ADR-2A5-001..004)
- ### 2.12 Phase 2B.1 Reconciliation (B2B-1..B2B-4)
- ## 3. Before / After Transaction Action-Count Table
- ## 4. Trust-State & Permanent-Hold Semantics
- ## 5. Race-Condition Matrix
- ## 6. Cross-Document Impact Register
- ## 7. Open Decisions & Blockers
- ## 8. Security & Correctness Review Checklist
- ## 9. Approval Checklist

### `docs/architecture/IAM-03B-v1.7.md`

- # IAM-03B - Consolidated Security Architecture Specification v1.7
- ## Change history
- ## 1. Scope and current implementation boundary
- ## 2. Copilot finding-to-correction matrix
- ## 3. Authoritative records and canonical authorization context
- ### 3.1 Record authority
- ### 3.2 Immutable execution context
- ## 4. Data model
- ## 5. State machines
- ### 5.1 Proposal and decision lifecycle
- ### 5.2 Grant and reservation lifecycle
- ### 5.3 Execution lifecycle
- ## 6. Time and deadline semantics
- ## 7. Audit receipt contract
- ## 8. Transaction specification T0–T12
- ### T0 — Event intake and idempotency claim
- ### T1 — Initial proposal creation
- ### T1F — Finalize proposal-creation audit
- ### T1X — Expiry intent for unfinalized proposal creation
- ### T1E — Normal expiry intent for a pending proposal
- ### T2 - Reserve authenticated approval intent
- ### T3 - Confirm approval and create non-consumable Grant
- ### T3F - Finalize Grant availability
- ### T3X — Fence approval that reaches deadline before finalization
- ### T4 — Reserve authenticated rejection intent
- ### T5 — Finalize rejection
- ### T6 - Atomic one-use Grant consumption and Execution creation
- ### T6F — Authorize execution after claim audit
- ### T7 - Fence expired, unclaimed Grant
- ### T8N — Normal reacquisition after terminal release
- ### T8E — Authorized early recovery and takeover
- ### T9I — Persist and audit action intent before external dispatch
- ### T9F — Enable one dispatch after action-intent audit
- ### T9C — Claim the single dispatch
- ### T9CF — Finalize the audited dispatch claim
- ### T10 — Record and finalize outcome
- ### T11 — Release reservation after audited terminal result
- ### T12 — Audit-gated finalizers
- ## 9. Crash and concurrency recovery matrix
- ## 10. Acceptance tests
- ### Authorization and context
- ### T0 and T1
- ### Approval, rejection and expiry
- ### T6/T7 and grant
- ### T8, T11, T12
- ### Grant revocation
- ### Dispatch and execution recovery
- ## 11. Remaining architectural decisions
- ## 12. State and transaction consistency review
- ## 13. Concurrency and external-side-effect review
- ## 14. Version correction matrices
- ### 14.1 v1.1 corrections preserved
- ### 14.2 v1.2 corrections
- ### 14.3 v1.3 review corrections
- ## 15. Grant issuance, expiry, authority and recovery - normative specification
- ### 15.1 Grant lifecycle state machine
- ### 15.2 R1 - grant window expires before decision deadline
- ### 15.3 R3 - approval binds immutable TTL policy
- ### 15.4 T2 - approval-intent transaction (5 actions)
- ### 15.5 T3 - approval confirmation and Grant creation (9 actions)
- ### 15.6 GrantIssued event and verifier
- ### 15.7 T3F - Grant availability finalization (8 actions)
- ### 15.8 R1 - T3X and lifecycle recovery
- ### 15.9 T6 - atomic one-use consumption (10 actions)
- ### 15.10 T7 - Grant expiry (9 actions)
- ### 15.11 T8N/T8E, T11 and finalizer ordering
- ### 15.12 T12-G exact finalization (8 actions)
- ### 15.13 Recovery matrix and acceptance criteria
- ### 15.14 Action-count register and R1-R17 traceability
- ### 15.15 Service principals, permissions and trust boundaries
- ### 15.16 LIVE gate
- ## 16. Post-availability Grant revocation
- ### 16.1 Revocation triggers and authority
- ### 16.2 Revocation states and invariants
- ### 16.3 T13 - authorized revocation intent and immediate fence (7 actions; no trusted-clock prerequisite)
- ### 16.4 GrantRevoked event and receipt verification
- ### 16.5 T13F - audit-gated revocation finalization (7 actions; clock-health independent)
- ### 16.6 T13/T13F races, expiry and consumed Grants
- ### 16.7 Revocation release, retry and recovery
- ### 16.8 Pre-T3F issuer/audit-key quarantine (TQ/TQF)
- #### TQ — quarantine trust version and immediately fence T3/T3F (4 actions)
- #### TQF — audit-gate terminal quarantine (3 actions)
- #### Pending Grant, historical evidence and recovery
- #### R13 race and recovery matrix
- ## 17. Deployment security decisions
- ### 17.1 Clock authority, uncertainty and degraded operation
- ### 17.2 IAM enforcement and trusted transaction code
- ### 17.3 Audit sink, WORM, receipt format and key custody
- ### 17.4 Lifecycle scheduling, bounded retries and escalation
- ### 17.5 External S3 authorization boundary and LIVE gate
- ## 18. Cross-reference and action-count register
- ### 18.1 Required adversarial outcome matrix (R12-R16)
- ## 19. Unresolved decisions and dependencies
- ## 20. Status and implementation boundary

### `docs/architecture/PHASE-2A.5-ARCHITECTURE-OWNER-DECISION-RECORD.md`

- # Phase 2A.5 — Architecture Owner Decision Record (ADR)
- ## ADR-2A5-001 — `T1` Transaction Contract (Six-Action Baseline)
- ## ADR-2A5-002 — Attestation TTL
- ## ADR-2A5-003 — Clock Uncertainty
- ## ADR-2A5-004 — Step Functions Execution Role Trust Boundary
- ## Preserved Architecture Invariants

### `docs/devdoc-security.md`

- # DevDoc AI Security Controls
- ## Outbound data checks
- ## Generated output checks
- ## Limitations

### `docs/README.md`

- # Security Documentation
- ## Purpose
- ## Documents
- ## Security Considerations
- ## Development Status

### `docs/RESUME_CHECKPOINT.md`

- # AWS Self-Healing Security Platform
- ## Current Handover — IAM-03A Stage 1.3A — 12 December 2026
- ### Store security progress
- ### Commit and test integrity
- ### Incomplete work and safety
- ### Next action
- ## Development Handover Checkpoint
- ## Current Handover — 8 December 2026
- ### Task 5 — ContextBuilder symlink handling and CI evidence — complete
- ### Roadmap and next work
- ## Current Handover — 1 December 2026
- ### Completed today
- ### Plan for 2 December
- ## Current Handover — 24 November 2026
- ### Current repository state
- ### DD-02D output security validation — complete
- ### Latest verified test results
- ### AWS self-healing platform status
- ### Documentation automation status
- ### Resume instructions
- ## 1. Historical Development Milestone — 15 November
- ## 2. Historical Development Summary — 18 November
- ### Event Validator Security Improvements
- ### Recorded Test Results at That Time
- ## 3. Historical Implementation Inventory
- ## 4. Selected Historical Git Development History
- ## 5. Historical Documentation Status — 18 November
- ## 6. Documentation Automation — Implemented Locally
- ## 7. Historical Development Plan — 19 November (Superseded)
- ### Phase 1 — Documentation Synchronization (Historical)
- ### Phase 2 — Documentation Automation (Completed since this plan)
- ### Phase 3 — Verification
- ## 8. Deployment Status and Safety
- ## 9. Development Rules
- ## Next Session Starting Instruction

### `docs/security-design.md`

- # Security Design — AWS Self-Healing Security Platform
- ## 1. Design Objective
- ## 2. Identity and Access Management
- ### Current Implementation
- ### Planned Production Controls
- ## 3. Security Event Validation
- ## 4. Remediation Authorization and Controls
- ## 5. Idempotency and Event Ownership
- ### Current Limitations
- ## 6. Logging and Audit
- ### Current Limitations
- ## 7. Monitoring and Metrics
- ## 8. Failure Handling
- ### Current Limitations
- ## 9. Post-Remediation Verification
- ## 10. Dry-Run and Deployment Safety
- ## 11. Current Scope
- ## 12. Outstanding Production Requirements
- ## 13. Testing and Validation
- ## 14. Implementation Status

### `docs/threat-model.md`

- # Threat Model — AWS Self-Healing Security Platform
- ## 1. Objective
- ## 2. Assets to Protect
- ## 3. Trust Boundaries
- ## 4. Threat Scenarios and Mitigations
- ## 5. Implemented Security Controls
- ### 5.1 Event Validation
- ### 5.2 Application-Level Authorization
- ### 5.3 Controlled Remediation
- ### 5.4 Idempotency and Event Ownership
- ### 5.5 Audit and Monitoring
- ### 5.6 Verification and Failure Handling
- ## 6. Planned Production Security Controls
- ## 7. Initial Scope
- ## 8. Testing and Evidence
- ## 9. Residual Risks
- ## 10. Threat Model Status

### `lambda/remediation_engine/README.md`

- # Remediation Engine
- ## Purpose
- ## Responsibilities
- ## Initial Use Case
- ## Development Status

### `policies/README.md`

- # Security Policies
- ## Purpose
- ## Planned Components
- ## Security Principles
- ## Development Status

### `PROJECT_STATUS.md`

- # AWS Self-Healing Security Platform - Project Status
- ## 1. Project Objective
- ## 2. Implemented Components
- ## 3. Implemented Security Controls
- ## 4. Latest Recorded Local Test Checkpoint (13 December 2026)
- ## 5. Recent Development History
- ## 6. Repository Documentation
- ## 7. Development Environment
- ## 8. Deployment Status
- ## 9. Remaining Engineering Priorities
- ## 10. Development Safety Requirements

### `README.md`

- # AWS Self-Healing Security Platform
- ## 1. Project Overview
- ## 2. Project Objectives
- ## 3. System Architecture
- ### 3.1 Current Implementation Architecture
- ### 3.2 Target AWS Architecture
- ### 3.3 Reference Multi-Account Architecture
- ## 4. Implemented Components
- ## 5. Security Controls
- ### IAM-03A implementation limitations
- ## 6. Testing & Validation
- ### 6.1 Latest Recorded Local Test Results (Historical — 13 December 2026)
- ### 6.2 Historical Test Execution Evidence
- ## 7. Technology Stack
- ## 8. Development Roadmap
- ### Completed
- ### In Progress / Planned
- ## 9. Project Safety & Deployment
- ## 10. Repository Structure
- ## 11. Project Status
- ## 12. Disclaimer

### `screenshots/README.md`

- # Screenshots & Evidence
- ## Purpose
- ## 1. Historical Local Test Execution Evidence
- ### Historical Test Results — 19 November 2026
- ## 2. Planned Evidence
- ## 3. Evidence Requirements
- ## 4. Development Status

### `terraform/README.md`

- # Terraform Infrastructure
- ## Purpose
- ## Planned Infrastructure
- ## Infrastructure Principles
- ## Development Status

### `tests/README.md`

- # Security Testing
- ## Purpose
- ## Implemented AWS Test Coverage
- ### 1. S3 Public Access Detection
- ### 2. Approved Remediation
- ### 3. Unauthorized Remediation
- ### 4. Duplicate Event Handling
- ### 5. Remediation Failure
- ### 6. Post-Remediation Verification
- ## DevDoc and Documentation Tool Coverage
- ## Testing Principles
- ## Development Status

### `tests/test_plan.md`

- # Test Plan — AWS Self-Healing Security Platform
- ## 1. Testing Objective
- ## 2. Functional Tests
- ## 3. Security Tests
- ### DevDoc Security Coverage
- ## 4. Evidence Collection
- ## 5. Testing Environment
- ## 6. Current Status

---

This inventory is automatically generated.
Manually maintained source documents are not modified.
