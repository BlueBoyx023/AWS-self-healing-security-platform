# IAM-03B - Consolidated Security Architecture Specification v1.7.1

**Version:** 1.7.1  
**Status:** Current consolidated architecture proposal for independent review; implementation is not authorized. v1.7.1 preserves the v1.7 architecture and completes the F1-F5 documentation consistency corrections concerning the T6 action count, T13F clock independence, permanent Reservation holds, physical enforcement limitations and cross-section reconciliation. This document supersedes v1.7 as the current proposal only; v1.0-v1.7 remain unchanged historical versions. No recommendation is an approved deployment decision.

The specification consolidates the original T0–T12 design and subsequent correction documents. Transaction actions are counted individually: each Update, Put and ConditionCheck is one action on a distinct item key. No transaction may act on the same item more than once. Subtransactions such as T6F and T9CF are explicit parts of the lifecycle, not replacements for the original transactions.

## Change history

- **v1.5:** Reconciled T6's eight-action transaction count and unique item keys; added audit-gated revocation for AVAILABLE Grants; incorporated clock, IAM, audit, lifecycle and external-S3 deployment decisions while retaining open approvals and the stale-worker limitation.
- **v1.6:** Removed trusted-clock health as a prerequisite for authenticated emergency T13; defined explicit issuer/key quarantine that fences T3/T3F for `ISSUANCE_AUDIT_PENDING` Grants; clarified why T13/T13F do not trust compromised approval/GrantIssued receipts; added R11 adversarial tests. T13/T13F remain 7/7 actions; T3/T3F become 9/8 actions respectively.
- **v1.7:** Added issuer/key trust-control checks to T6 (10 actions); reconciled T7 (9) and T12-G (8) with exact action enumerations; specified permanent hold when quarantine invalidates ordinary-expiry evidence; aligned revocation-only receipt exceptions across T13/T13F/T11/T12-R/T8N; added R16/R17 acceptance and metadata.
- **v1.7.1:** Documentation consistency correction only. It explicitly supersedes the historical v1.5/v1.6 eight-action T6 descriptions, retains T6 as ten actions on ten distinct logical item keys (mapping to distinct physical keys in the selected DynamoDB schema), reinforces T13F's clock-independent but audit-evidence-dependent behavior and permanent-hold availability limitation, and reconciles the physical-enforcement and deployment-security statements without changing the architecture or resolving an open deployment decision.
- **v1.4:** GrantIssued audit-gated availability, approved TTL binding, R1 expiry recovery, explicit service principals and LIVE prerequisites.
- **v1.3:** Complete T0-T12 baseline retained except explicit Section 15 supersessions.

## 1. Scope and current implementation boundary

The repository currently has an in-memory approval/idempotency store, an append-only local JSON Lines audit logger, and a remediation function that rejects LIVE execution. The orchestrator does not provide a valid approval grant to remediation, so the current orchestrated path cannot reach post-remediation verification. There is no production grant issuer, authenticated human approval interface, durable approval state or distributed coordination. GrantIssued/T3F below are proposed only.

Those are current limitations, not IAM-03B capabilities. DynamoDB, an audit service, an identity provider, and Step Functions are proposed components only. LIVE S3 remains disabled.

DynamoDB transactions are atomic within one AWS account and Region. They do not include external audit-sink writes or S3 calls. Transactions also have limits, including restrictions against acting on the same item twice in one transaction. The implementation must account for the current [DynamoDB transaction constraints](https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Constraints.html) and [TransactWriteItems semantics](https://docs.aws.amazon.com/amazondynamodb/latest/APIReference/API_TransactWriteItems.html).

## 2. Copilot finding-to-correction matrix

| Finding | Correction in this specification |
|---|---|
| 1. T6 transaction count | Earlier v1.5/v1.6 descriptions record eight actions on eight distinct item keys. v1.7.1 supersedes those historical counts: the current normative T6 in Section 15.9 contains ten actions on ten distinct logical item keys (requiring ten distinct physical keys in the selected DynamoDB schema), adding the two trust-control ConditionChecks. Earlier six-action formulations are also historical and superseded. |
| 2. External dispatch could repeat | T9C creates one immutable Dispatch claim; T9CF consumes its one-shot application authorization before the sole permitted attempt. Retries never reissue permission. Ambiguous results stay fenced; no exactly-once S3 guarantee is claimed. |
| 3. T7 lacks Proposal condition | T7 condition-checks Proposal state, version, context digest and generation, plus the verified approval receipt. |
| 4. T8E incomplete | T8E specifies its items, authorization receipt, deterministic recovery ID, replacement ownership, outbox records and T12-S finalization. |
| 5. T8N terminal reacquisition unclear | T8N conditions on an audit-finalized release after rejection, expiry, grant expiry, or verified execution outcome. It increments the generation and creates the next proposal/reservation. |
| 6. Receipt trust underspecified | Verifier-only creation, immutable keys, signature/readback checks, least-privilege roles, no TTL, WORM retention requirements and finalizer ConditionChecks are specified. Application-level conditional writes are distinguished from administrative/storage immutability. |
| 7. Execution reservation release unclear | T11 releases only after a verified terminal Execution or decision, never for an unknown operation. Release is itself recorded; T8N waits for its verified receipt. |
| 8. Authorization context incomplete | One versioned canonical context binds AWS partition, account, region, canonical resource identity, action, exact desired configuration, trusted policy evidence and context digest. Verified approver identity and decision evidence are bound to the Decision/Grant and audit payload. |
| R6. T6 count contradicted by earlier section | Section 15.9 is the current normative v1.7.1 T6 definition and enumerates ten actions on ten distinct logical item keys (requiring ten distinct physical keys in the selected DynamoDB schema). The eight-action v1.5/v1.6 descriptions and six-action earlier formulations remain historical, explicitly superseded records, not the current design. |
| R7. AVAILABLE Grant revocation undefined | Section 16 defines authenticated revocation intent, immediate non-consumable fencing, GrantRevoked outbox/receipt, finalization, release ordering, T6/T7 conflict behavior, and the consumed-grant incident boundary. |
| R8. Emergency revocation depended on healthy clock | Sections 6, 16.3-16.7 and 17.1: T13 authenticates and authorizes a narrowly scoped emergency request without relying on local clock health; records timestamp quality explicitly; T13F uses no deadline predicate. T6/T7 and other time-dependent controls retain conservative trusted-clock checks. |
| R9. Issuer/key compromise before T3F | Sections 4, 5.2, 15.5-15.7, 16.8 and 18: versioned issuer and audit-key trust controls, quarantine transactions TQ/TQF, and mandatory active-trust ConditionChecks in T3 and T3F. A quarantined pending Grant stays permanently non-consumable and held; no automatic reissuance or approval reuse. |
| R10. T13F depended on compromised historical receipts | Sections 16.3-16.5 and 16.8: T13/T13F preserve approval and GrantIssued receipt references as untrusted history but do not require them; GrantRevoked uses a separately administered, independently verifiable trust domain. Acceptance tests cover absent/invalid historical receipts without weakening ordinary T3F/T6 receipt requirements. |
| R11. Missing adversarial cases | Sections 15.13, 16.7-16.8 and 18 add clock-loss, quarantine/T3F race, compromised historical receipt, outage, T6/T13 and T7/T13 concurrency, lost-response and duplicate-recovery tests. |
| R12. TQ/T6 authorization race | Sections 8 (T6), 15.9, 16.6 and 18: T6 condition-checks exact ACTIVE IssuerTrustControl and AuditKeyTrustControl versions bound to Grant; TQ updates the same items, serializing consumption against quarantine. T13 is still required for audit-gated terminal revocation of AVAILABLE Grants, but not to block T6. |
| R13. T7/TQ stranded Reservation | Sections 15.10, 15.12, 16.8 and 18: T7-before-TQ / TQ-before-T7 / simultaneous outcomes are explicit. If quarantine prevents trusted expiry finalization, preserve the Grant/Reservation fence permanently; do not consume compromised receipts, release, or reacquire. |
| R14. T7/T12-G action counts | Sections 15.10, 15.12, 15.14 and 18 enumerate T7's nine and T12-G's eight distinct logical item keys (each requiring distinct physical keys in the selected DynamoDB schema). Historical seven/six counts are superseded. |
| R15. Compromised-receipt exception scope | Sections 16.3-16.7 and T8N/T11/T12-R definitions: only revocation/release/reacquisition after verified GrantRevoked may omit compromised approval/GrantIssued receipts; current identity/version, GrantRevoked and release evidence remain mandatory. T3F, T6 and ordinary expiry remain receipt-gated. |
| R16. T13F acceptance gaps | Sections 15.13 and 16.7–16.8 require success with untrusted historical evidence only with valid independent GrantRevoked proof, and failures for invalid proof, clock/audit outage, duplicate/lost responses, while preserving T3F/T6 gates. |
| R17. Version metadata | Title, status and change history identify v1.7.1 as the current consolidated proposal; v1.0-v1.7 remain preserved history. |
| v1.1-A. T2/T4 reservation race | Both transactions include a Reservation `ConditionCheck` bound to proposal, generation, owner hash, context digest, expected state and state version in the same transaction as Proposal and Decision writes. |
| v1.1-B. T8N release proof and generation retry | T8N condition-checks the exact immutable verified release receipt and updates only the exact `RELEASED` Reservation version. Lost-response recovery reuses the same proposal ID and generation. |
| v1.1-C. T1X/T3X ambiguity | Both expiry transactions list each DynamoDB action, key, conditional expression, deterministic ExpiryIntent/Outbox IDs, state-version checks and lost-response handling. |
| v1.1-D. T9C dispatch audit gap | A verified dispatch-claim receipt and T9CF finalization are mandatory before any external API attempt. Ambiguous operations are never automatically redispatched. |
| v1.1-E. T11/T12-R release gap | T11 creates a release intent and outbox; verified sink receipt precedes T12-R finalization. T8N requires the finalized release receipt and exact released Reservation version. |
| v1.2-A. T6 claim outbox omission | Added the claim AuditOutbox action; v1.5's historical complete count was eight, with the outbox as action 8. v1.7.1 supersedes that count with ten actions. |
| v1.2-B. T3X action count | Corrected T3X to six actions and enumerated its six distinct item keys. |
| v1.2-C. T8E incompleteness | Added full recovery transaction paths, deterministic identifiers, exact writes/conditions, rejection preservation, receipt ordering and race behavior. |
| v1.2-D. T9CF retry ambiguity | Separated permission from attempt; a repeated T9CF result cannot re-authorize another API attempt. Documented unavoidable S3 boundary/stale-worker limits and fail-closed behavior. |
| v1.2-E. Receipt immutability | Added enforceable service roles, immutable storage/retention requirements, key management and limits of DynamoDB conditional writes. |
| v1.2-F. T8N receipt retention | Defined non-expiring release proof and exact fail-closed availability checks before reacquisition. |
| v1.3-M1. T3 grant issuance | Added exact state/version/identity conditions, deterministic grant-expiry derivation, bounded lifetime, and retry recovery. |
| v1.3-M2. T1 idempotency binding | Added EventIdempotency ConditionCheck to T1 and reconciled its five-action write set. |
| v1.3-M3. Release and supersession finalizers | Enumerated path-specific T11/T12-S/T12-R actions, authority records, receipts, and counts. |
| v1.3-M4/L1. Recovery races | Removed impossible T1F/T1E and T8N/T8E races; identified T8E/T5 and T8E/T3/T3X as the real decision races and explained its disjointness from release states. |
| v1.3-L2. Identifier canonicalization | Unified audit/object/transaction IDs under one versioned, domain-separated, length-delimited hash definition. |

## 3. Authoritative records and canonical authorization context

### 3.1 Record authority

Each lifecycle has one authoritative record:

- **Event:** intake identity, payload digest and event-processing lease/epoch.
- **Proposal:** proposal and approval-decision lifecycle only.
- **Reservation:** current resource reservation, owner and generation.
- **Decision:** authenticated approval/rejection intent and audit status.
- **Grant:** availability, consumption and expiration.
- **Execution:** dispatch, external outcome and verification lifecycle.
- **Dispatch:** the immutable single logical dispatch claim for one Execution.
- **DispatchPermit:** the one-shot authorization slot; its `permit_state` is authoritative for whether a dispatch authorization was consumed.
- **ExpiryIntent:** one deterministic expiry attempt and its audit payload.
- **Audit receipt:** verified evidence for a specific immutable audit payload.

The Proposal may contain an `execution_id` reference or non-authoritative reporting summary. It must not duplicate Execution states. Consumers obtain execution status from the Execution record.

### 3.2 Immutable execution context

The canonical context must include, at minimum:

- Context schema/version.
- AWS partition.
- Trusted 12-digit account ID and region.
- Resource type and canonical resource identity.
- For S3, bucket name and verified owner account. An S3 bucket ARN alone does not establish the bucket’s owning account.
- Action identifier and action-schema version.
- Exact desired configuration, including all four Block Public Access settings as exact Boolean `true` values for this action.
- Trusted policy decision, policy version and authorization evidence reference.
- Trusted deployment environment and execution mode (`DRY_RUN` for this milestone).
- Event identity and original-event digest.
- Proposal ID and reservation generation.

The resource/account/region values must be resolved by a trusted authorization component, not copied as authority from event fields or caller input. Approver identity belongs in the authenticated Decision and its audit event, not in caller-controlled proposal context. The Grant binds the proposal context digest to the accepted Decision and its verified audit receipt.

Canonical serialization must be versioned and deterministic. The context digest is computed internally, for example:

```text
context_digest = SHA256("iam03b-context-v1\0" || canonical_context_bytes)
```

The original-event digest remains a separate value. The repository’s existing custom JCS implementation must not be represented as fully RFC 8785 compliant without conformance evidence.

## 4. Data model

A single-table or multi-table DynamoDB layout remains a deployment decision. All transaction participants must be in the same account and Region.

| Item | Required fields |
|---|---|
| **Event** | Event key, original-event digest, intake state/version, event lease owner hash, lease epoch and expiry, current attempt ID, current proposal sequence/reference |
| **EventIdempotency** | Uniqueness scope, event key, immutable payload digest, canonicalization version, initial request ID, intake result/version, current attempt ID/sequence/proposal reference, retention/tombstone metadata |
| **Proposal** | Proposal ID, immutable context or immutable context reference, context digest, original-event digest, decision deadline, reservation generation, proposal state/version, decision reference, optional execution reference |
| **Reservation** | Canonical bucket key, proposal ID, generation, owner hash, context digest, state, monotonically increasing state version, applicable reservation expiry, revocation identity and release identity/digest |
| **Decision** | Decision ID, proposal ID, verified subject/issuer, policy version/digest, decision, requested/max/effective TTL, trusted decision time, time-model, grant expiry, generation and state/version |
| **AuditOutbox** | Deterministic audit ID, event type, canonical payload, payload digest, associated object IDs, delivery state and retry metadata |
| **AuditReceipt** | Audit ID, exact payload digest, sink record/version ID, sink acceptance time, immutable evidence bytes or signed reference, explicit `VERIFIED` status, verifier/key ID, signature/verification metadata, retention class and non-expiring receipt key |
| **ExpiryIntent** | Deterministic expiry ID, proposal/decision IDs, trigger state/version, generation, context digest, deadline and expiry payload digest |
| **Grant** | Deterministic grant ID; proposal/decision/resource/action/context; reservation owner/generation; approval, GrantIssued and GrantRevoked receipt IDs/digests; runtime issuer; policy version/digest; requested/max/effective TTL; timestamps/expiry; state/version including ISSUANCE_AUDIT_PENDING, AVAILABLE, CONSUMED, REVOCATION_AUDIT_PENDING, REVOKED, GRANT_EXPIRY_AUDIT_PENDING and EXPIRED |
| **IssuerTrustControl / AuditKeyTrustControl** | Separate, versioned trust-control items keyed by canonical issuer principal/version and audit signing key ID/version; explicit ACTIVE or QUARANTINE_AUDIT_PENDING or QUARANTINED status; compromise/incident reference, effective transaction version, deterministic quarantine ID, outbox/receipt references. Missing, unknown, pending-quarantine or quarantined status is not trusted. Quarantine is irreversible for that version. |
| **TrustIncident** | Deterministic incident ID; target trust-control key/type/version; authenticated independent security authority; reason and incident reference; request-idempotency key; exact prior version; immutable payload digest; state/version and receipt reference. |
| **RevocationIntent** | Deterministic revocation ID; grant/proposal/decision IDs; resource/action/context; reservation owner/generation; request ID and authenticated revoker principal; reason code and incident reference; authorization-policy version; request time/time-model; exact GrantIssued/approval receipt references; immutable payload digest; state/version and resulting receipt reference |
| **GrantTTLPolicy / PolicyActivation** | Immutable policy version/digest, requested TTL bound, maximum lifetime, time-model and active policy pointer |
| **Execution** | Execution ID, grant/proposal IDs, context/action digest, generation, claim state/version, dispatch ID/owner epoch, outcome and verification evidence references |
| **Dispatch** | Immutable one-dispatch claim keyed by execution ID; dispatch ID, execution ID, owner hash/epoch, generation, context/action digests and claim audit ID/digest |
| **DispatchPermit** | One mutable permit item keyed by execution ID; dispatch ID, owner ID/epoch, generation, `permit_state` (`UNUSED`/`PERMIT_CONSUMED`), one-shot attempt ID, state version and uncertainty marker. This is the sole authority for whether the application-level attempt slot has been consumed. |
| **RecoveryRequest** | Deterministic recovery ID, authenticated recovery principal, reason, old proposal/generation, requested replacement, authorization receipt and recovery state/version |

Owner tokens and grant capabilities must not be returned through public status views. Store hashes or opaque references where possible.

## 5. State machines

### 5.1 Proposal and decision lifecycle

```text
PROPOSAL_AUDIT_PENDING
  -> PENDING_APPROVAL
  -> PROPOSAL_EXPIRED_AUDIT_PENDING

PENDING_APPROVAL
  -> APPROVAL_AUDIT_PENDING
  -> REJECTION_AUDIT_PENDING
  -> EXPIRY_AUDIT_PENDING
  -> SUPERSEDED_AUDIT_PENDING

APPROVAL_AUDIT_PENDING
  -> APPROVED
  -> APPROVAL_EXPIRED_AUDIT_PENDING
  -> SUPERSEDED_AUDIT_PENDING

REJECTION_AUDIT_PENDING
  -> REJECTED
  -> [exceptional recovery may fence Reservation, but cannot erase this intent]

EXPIRY_AUDIT_PENDING
  -> EXPIRED

PROPOSAL_EXPIRED_AUDIT_PENDING
  -> EXPIRED

APPROVAL_EXPIRED_AUDIT_PENDING
  -> EXPIRED

SUPERSEDED_AUDIT_PENDING
  -> SUPERSEDED
```

The related record transitions are:

```text
Decision:
  APPROVAL_AUDIT_PENDING -> APPROVAL_CONFIRMED               [T3]
  APPROVAL_AUDIT_PENDING -> APPROVAL_EXPIRED_AUDIT_PENDING  [T3X]
  APPROVAL_AUDIT_PENDING -> CANCELLED_SUPERSEDED_AUDIT_CONFIRMED [T12-S, eligible T8E path only]
  REJECTION_AUDIT_PENDING -> REJECTED                        [T5]
  REJECTION_AUDIT_PENDING -> REJECTION_AUDIT_PENDING         [T8E preserves; T12-S confirms recovery only]
  APPROVAL_EXPIRED_AUDIT_PENDING -> APPROVAL_EXPIRED          [T12-A]

ExpiryIntent:
  PENDING -> AUDIT_CONFIRMED                                  [T12-P / T12-A / T12-G]

RecoveryRequest:
  RECOVERY_AUDIT_PENDING -> AUDIT_CONFIRMED                   [T12-S]
```

Normal expiry never overwrites an accepted rejection. A rejection reserved before the decision deadline may be finalized after the deadline, but only after its audit receipt is verified. If that audit cannot be confirmed, the rejection remains pending and normal release/takeover is blocked.

An authorized early recovery may replace a reservation while a rejection intent is pending only after separate recovery authorization and audit evidence. It preserves the Decision record and rejection state; it does not turn the decision into a rejection or discard it. T5 can later finalize the rejection independently of the replacement Reservation.

### 5.2 Grant and reservation lifecycle

```text
Grant:
  ISSUANCE_AUDIT_PENDING -> AVAILABLE [T3F, verified GrantIssued receipt]
  ISSUANCE_AUDIT_PENDING + matching quarantined trust version -> issuance-finalization eligibility permanently denied [TQ; Grant/Reservation remain pending/held]
  AVAILABLE -> CONSUMED [T6 only]
  AVAILABLE + bound trust control not ACTIVE -> effective consumption denied [T6 ConditionChecks; stored Grant remains AVAILABLE pending T13]
  AVAILABLE -> REVOCATION_AUDIT_PENDING [T13, authenticated revocation authorization]
  REVOCATION_AUDIT_PENDING -> REVOKED [T13F, verified GrantRevoked receipt]
  ISSUANCE_AUDIT_PENDING | AVAILABLE -> GRANT_EXPIRY_AUDIT_PENDING [T7]
  GRANT_EXPIRY_AUDIT_PENDING -> EXPIRED [T12-G]
  GRANT_EXPIRY_AUDIT_PENDING + bound trust version quarantined -> permanently fenced; no T12-G/release/reacquisition [R13]

Reservation:
  HELD -> APPROVED_HOLD -> EXECUTING
  HELD -> EXPIRY_AUDIT_PENDING | APPROVAL_EXPIRY_AUDIT_PENDING
  APPROVED_HOLD -> GRANT_EXPIRY_AUDIT_PENDING
  APPROVED_HOLD -> REVOCATION_AUDIT_PENDING -> REVOKED_HOLD [T13/T13F]
  eligible terminal -> RELEASE_AUDIT_PENDING -> RELEASED
  RELEASED -> HELD at generation + 1 [T8N only]

IssuerTrustControl / AuditKeyTrustControl:
  ACTIVE -> QUARANTINE_AUDIT_PENDING [TQ, immediate issuance-finalization fence]
  QUARANTINE_AUDIT_PENDING -> QUARANTINED [TQF, independent verified quarantine receipt]
  QUARANTINED is terminal for that issuer/key version
```

T3 confirms the authenticated human decision but creates only an `ISSUANCE_AUDIT_PENDING` Grant and GrantIssued outbox. Grant is non-consumable until T3F validates the exact receipt and current Reservation/policy/trust bindings. TQ does not mutate each matching Grant; the quarantined TrustControl is authoritative and permanently denies T3F, leaving that Grant pending and its Reservation held. T6 is the only consumption path. T13 immediately removes consumption authority by changing an AVAILABLE Grant and its Reservation to revocation-pending states; T13F makes revocation terminal only after the exact GrantRevoked receipt verifies. T7 fences eligible pending or available Grants at fixed expiry; T12-G finalizes expiry subject to unquarantined trust. T11/T12-R release only after required terminal audit, including the revocation branch defined in Section 16. During the R1 interval, reservation remains held; audit outage blocks release and T8N. No expiry or retry extends a Grant. T8N/T8E are the only generation-changing paths. No takeover is allowed for executing or uncertain operations.

### 5.3 Execution lifecycle

```text
CLAIM_AUDIT_PENDING
  -> READY

READY
  -> ACTION_AUDIT_PENDING             [future LIVE design only]
  -> DRY_RUN_OUTCOME_AUDIT_PENDING

ACTION_AUDIT_PENDING
  -> DISPATCH_READY                   [verified action-intent receipt]

DISPATCH_READY
  -> DISPATCH_CLAIM_AUDIT_PENDING     [T9C creates the sole claim and outbox]

DISPATCH_CLAIM_AUDIT_PENDING
  -> DISPATCH_AUTHORIZED              [T9CF verifies and finalizes claim receipt]
  -> remains pending                   [audit unavailable; no external call]

DISPATCH_AUTHORIZED
  -> SUCCESS_AUDIT_PENDING               [definitive success response/request ID recorded by T10R]
  -> FAILURE_AUDIT_PENDING               [definitive failure response/request ID recorded by T10R]
  -> OUTCOME_UNKNOWN                     [timeout, crash, lost response, or uncertainty whether request was sent]

OUTCOME_UNKNOWN
  -> RECONCILIATION_PENDING           [designated reconciler only]
  -> remains OUTCOME_UNKNOWN

RECONCILIATION_PENDING
  -> RECONCILED_SUCCESS_AUDIT_PENDING
  -> RECONCILED_NOT_APPLIED_AUDIT_PENDING
  -> remains OUTCOME_UNKNOWN

DRY_RUN_OUTCOME_AUDIT_PENDING
  -> DRY_RUN_COMPLETED

SUCCESS_AUDIT_PENDING
  -> EXECUTION_VERIFIED

FAILURE_AUDIT_PENDING
  -> EXECUTION_FAILED

RECONCILED_SUCCESS_AUDIT_PENDING
  -> EXECUTION_VERIFIED

RECONCILED_NOT_APPLIED_AUDIT_PENDING
  -> EXECUTION_FAILED
```

Every terminal Execution state requires the specified verified audit receipt. A reconciliation finding that the desired configuration currently exists does not necessarily prove that a particular API call caused it; the record must distinguish observed resource state from attributed operation success.

The dispatch-claim receipt is mandatory before an external API attempt. T9C creates a claim but does not authorize a call. T9CF verifies the receipt and consumes the only durable attempt slot. `DISPATCH_AUTHORIZED` means only that the exact owner invocation received the one-shot application permission; it is not evidence that S3 received a request. A definitive AWS response/request ID must be durably recorded by T10R before the operation can enter verification. No durable record can atomically prove that a network request crossed the S3 boundary. A crash, lost response or uncertainty whether it was sent remains `OUTCOME_UNKNOWN`; there is no redispatch or reassignment. Because DynamoDB cannot atomically consume this slot at the S3 boundary, the one-shot slot prevents a later application invocation from obtaining another permission, not an exactly-once external effect or a paused worker from later resuming. No terminalization, release or replacement is allowed while that worker may still call S3.

## 6. Time and deadline semantics

Use UTC epoch timestamps with an explicit unit and a monitored trusted-time source. DynamoDB condition expressions compare supplied values; they do not supply trusted “now.” The acceptable clock-error bound and degraded-clock behavior must be chosen before implementation.

Let `[now_lower, now_upper]` be the time interval based on the documented clock-error bound:

- Approval/finalization/claim: `now_upper < deadline`.
- Expiry/takeover: `now_lower >= deadline`.
- Exact equality at a perfectly known clock: approval fails; expiry/takeover is eligible.
- If the uncertainty interval overlaps the deadline, neither transition proceeds.
- If clock health is unknown, fail closed for every deadline-dependent approval, grant availability/consumption, expiry, takeover, dispatch or release decision. This rule is unchanged for T6, T7 and all other time-sensitive transactions.
- Exception limited to T13: authenticated, policy-authorized emergency revocation removes authority and does not depend on local trusted-time health. Its request record must state the clock source and health, uncertainty, observation status, and nullable local UTC observation. A UTC value observed while degraded is labeled `UNTRUSTED_OBSERVATION` and is never treated as trusted time or used in deadline predicates. A local monotonic reading may be recorded with runtime-instance ID for diagnostics only; it is not a cross-host timestamp. Any authenticated assertion's own signed issuance time is preserved as issuer-provided evidence, not substituted for request-receipt time.
- T13F is also not deadline-dependent: it verifies the exact independently trusted receipt and current versions and can finalize after T13 even if the finalizer's clock is degraded. It does not require or persist a local trusted timestamp; clock health may be emitted as non-authoritative operational telemetry. Receipt sink acceptance time is retained as sink evidence, not as a replacement local clock.

`decision_deadline` and `grant_expires_at` are distinct. After T3, approval is historically finalized; a delayed execution claim remains possible only until `grant_expires_at`.

T13's trusted ingress creates and signs one immutable request envelope containing request ID, authenticated principal/session reference, authorization result, target binding, incident/reason evidence, time-quality status and a nullable observation. Retries reuse this exact envelope; callers cannot supply or edit its timestamp fields. Deterministic IDs bind the envelope and immutable target state, not a newly sampled retry timestamp. If the original response is lost, a strong read recovers its exact intent/payload; if no transaction committed, the trusted ingress must either reuse the same signed envelope or issue a new request ID/envelope. T13 still requires authenticated principal/session verification, independent emergency authorization, scoped resource/action/Grant binding, replay/idempotency checks, exact Grant/Reservation/Proposal/Decision conditions, and the audit outbox transaction. Clock degradation does not relax or alter expiry comparisons in other transactions.

## 7. Audit receipt contract

All audit IDs, object IDs and transaction request IDs use one canonical hash function. `H(domain, fields...)` is SHA-256 over `domain_ascii || 0x00 || (uint64_be(byte_length(field)) || field_bytes)*`. Domains are fixed registered ASCII strings and may not contain NUL. Other fields use UTF-8; integers use canonical base-10 ASCII; structured fields use the specified versioned canonical serialization; digest fields use lowercase hexadecimal ASCII. A versioned map such as `canonical_expected_version_map` uses sorted canonical keys and canonical integer values before it is framed as one field. The domain is mandatory and versioned. No identifier uses unframed string concatenation.

Each logical audit event has a deterministic idempotency key derived from its versioned canonical payload:

```text
audit_id = hex(H("iam03b-audit-v1", event_type, object_id, decimal(state_version), payload_digest))
```

Transaction operation IDs use `H("iam03b-txn-v1", transaction_type, operation_id, payload_digest, canonical_expected_version_map)`. When a DynamoDB `ClientRequestToken` is used, derive its 32-character lowercase hexadecimal value from the first 16 bytes of this transaction hash; persist the full hash and operation ID with the transaction’s durable records. Retries reuse the same token and byte-identical request. The DynamoDB token's service-side idempotency window is not the durable replay control; conditional state/version checks and persisted deterministic IDs remain authoritative after that window. A changed payload or expected version produces a different operation ID and is not treated as the same retry.

Same key/same payload is an idempotent retry. Same key/different payload is an integrity conflict.

The receipt must bind the audit ID, event type, payload digest, proposal/decision/grant/execution IDs, context digest, generation, sink record/version ID and sink acceptance time. It must be authenticated with a sink signature verified against trusted keys, or confirmed through a separately authorized authoritative sink lookup. The selected sink must provide the required durability, immutability and retention guarantees; a signature alone does not establish durable retention.

A trusted verifier validates the evidence, then creates an immutable AuditReceipt item with conditional `attribute_not_exists`. It may not update or delete a receipt after creation. The finalizer strongly reads and independently validates the receipt’s signature/record bytes and all bindings. Its transaction condition-checks the immutable receipt key and exact digests/status. A Boolean `confirmed` value is never sufficient.

Required role separation: (1) audit delivery workers may read/claim outbox items and write to the sink, but cannot create verified receipts or change lifecycle records; (2) receipt verifiers may read sink evidence, verify signatures/record bytes and conditionally create receipts, but cannot update decisions, grants or executions; (3) lifecycle finalizers may read verified receipts and run only conditional lifecycle transactions, but cannot forge or replace receipts; (4) ordinary application roles cannot delete or update receipt items. Use separate roles and, where table layout permits, resource/key-scoped permissions. Protect signing keys with a dedicated key-management role, rotation and audit; verifiers receive verify-only access where supported. Receipts carry a key ID and signature algorithm/version. Retain trusted verification keys for at least the full indefinite receipt-retention period; key retirement must not make historical receipts unverifiable. Key compromise requires a documented trust-store revocation/revalidation procedure and fail-closed handling for affected receipts. No one service role should both issue sink evidence and attest that same evidence is independently valid.

| Role | AuditOutbox | AuditReceipt | Lifecycle records | Audit sink / keys |
|---|---|---|---|---|
| Delivery worker | Read/claim and update delivery metadata by conditional lease | No write; no authority to mark verified | No write | Append/deliver only; no delete or retention changes |
| Receipt verifier | Read payload | Read sink evidence; conditional create only; no Update/Delete | No write | Verify signature or authoritative record; verify-only key access |
| Lifecycle finalizer | Read | Read and condition-check; no write | Only named conditional transitions | No sink record or key administration |
| Application/approval API | Create only its scoped intent/outbox via approved transaction | No write | No arbitrary approval, grant, receipt or terminal-state writes | No audit deletion or key administration |
| Execution dispatcher | Read exact READY/authorized Execution, Dispatch and DispatchPermit; no permit reset | Read/condition-check only | No approval/grant or arbitrary state writes | Only the narrowly scoped action role; no audit/key administration |
| Audit/key administrator | No ordinary lifecycle write | No ordinary receipt write | No approval/grant/Execution write | Separate privileged role; all changes separately approved and logged |

Conditional `attribute_not_exists` is an application-level write-once guard, not administrative immutability. Receipt and sink evidence must be retained in a storage configuration with enforced retention/deletion protection (for example, a separately administered WORM-capable audit store); account administrators, key administrators and break-glass access must be separated and audited. Receipt items have no TTL. Their retention is indefinite for authorization/recovery use; archival may copy evidence but cannot remove the authoritative receipt while any lifecycle or replay proof may depend on it. The specific sink, WORM mode, retention controls, key custody and recovery process must be verified before implementation. If a required receipt is missing, expired, unverifiable or inaccessible, finalization and reacquisition fail closed.

## 8. Transaction specification T0–T12

For all transactions, request IDs and object IDs follow the single canonical `H` definition in Section 7 and are deterministic or persisted before retry. Canonical structured payloads use the versioned serialization in Section 3. A lost response is resolved by strongly reading the involved records and comparing operation ID, payload digest, state version and generation. Retry only the identical operation while its preconditions still hold.

### T0 — Event intake and idempotency claim

- **Items:** EventIdempotency, Event, intake AuditOutbox.
- **Deterministic IDs:** `attempt_id = H("event-attempt-v1", scoped_event_key, payload_digest)`; intake `audit_id` follows Section 7.
- **Transaction actions:** (1) Put EventIdempotency at its canonical scoped key with `attribute_not_exists(PK)`; persist scoped key, immutable payload digest, canonicalization version, initial request/attempt IDs, current attempt ID, proposal sequence 0, absent proposal reference, intake state/version and retention metadata. (2) Put Event at `EVENT#<event_key>` with `attribute_not_exists(PK)`; persist the same original-event digest and attempt ID, `IN_PROGRESS`, state version 1, current proposal sequence 0, generated lease-owner hash, lease epoch 1 and bounded lease expiry. (3) Put intake AuditOutbox at `AUDIT#<audit_id>` with `attribute_not_exists(PK)` and the canonical event payload/digest. Three distinct keys commit atomically.
- **Conditions:** The tenant/account, source and source event ID are authenticated or derived from the trusted event source; canonical payload digest covers the complete validated event. A conflicting digest under the same idempotency scope fails.
- **State:** Event becomes `IN_PROGRESS`; no Proposal or Grant is created.
- **Idempotency:** Key scope is trusted tenant/account + event source + source event ID; payload digest binds the entire canonical event.
- **Lost response/crash:** Strongly read both deterministic keys. Same digest returns the existing result; different digest is quarantined/rejected. Never claim a second lease from a lost response.
- **Concurrency/audit:** Conditional Put ensures one winner. On conditional failure, strongly read EventIdempotency/Event/outbox: exact same digest and attempt recovers the existing result; conflicting/mixed records fail closed. Outbox commits with intake state.

### T1 — Initial proposal creation

- **Items:** Update Event; ConditionCheck EventIdempotency; Put Proposal; Put Reservation; Put proposal-creation AuditOutbox.
- **Transaction actions:** (1) Update Event at `EVENT#<event_key>` with `event_key = :event_key AND state = IN_PROGRESS AND state_version = :event_version AND lease_owner_hash = :owner_hash AND lease_epoch = :lease_epoch AND lease_expires_at > :now_upper AND original_event_digest = :payload_digest AND current_attempt_id = :attempt_id AND proposal_sequence = 0`; link proposal ID and increment version. (2) ConditionCheck EventIdempotency at its canonical scoped key with exact tenant/account, source, source event ID, payload digest, canonicalization version, intake request ID, `current_attempt_id = :attempt_id`, `proposal_sequence = 0`, absent proposal reference and state version; require the record’s immutable digest to equal `:payload_digest`. (3) Put Proposal with `attribute_not_exists(PK)`. (4) Put Reservation with `attribute_not_exists(PK)` and initial generation 1. (5) Put proposal-creation AuditOutbox with `attribute_not_exists(PK)` and the deterministic audit ID/payload digest.
- **Conditions:** Event lease owner hash/epoch and lease deadline are current under the T1 transaction; Event and EventIdempotency both bind the exact same original payload digest and attempt; no prior proposal exists for this attempt; Reservation is absent and generation floor is zero.
- **Writes:** Proposal `PROPOSAL_AUDIT_PENDING`; Reservation `HELD`, generation 1, owner hash, context digest and expiry equal decision deadline; link Event and advance/release event lease; create outbox.
- **Idempotency:** Proposal/request ID is persisted and reused; context and event digests must match.
- **Lost response/crash:** Strongly read all five items by deterministic keys. If the same event/idempotency digest, proposal, reservation generation and outbox are present, recover that result. Retry the identical transaction only if the original Event and EventIdempotency versions still match and all three deterministic Put keys are absent. A mixed or conflicting result fails closed. DynamoDB transaction is all-or-nothing.
- **Concurrency:** Duplicate T1 calls contend on Event and Reservation conditions; one commits.

### T1F — Finalize proposal-creation audit

- **Items:** Update Proposal; condition-check Event; condition-check Reservation; condition-check verified AuditReceipt.
- **Conditions:** Proposal is `PROPOSAL_AUDIT_PENDING`, expected version/context/generation/deadline; Event is linked to the same proposal/lease epoch; Reservation identity, generation, owner hash, context and expiry match; `now_upper < decision_deadline`; receipt binds the proposal-creation payload.
- **Writes:** Proposal becomes `PENDING_APPROVAL`; increment state version and store receipt reference.
- **Audit:** Receipt must be independently verified before transaction; transaction condition-checks exact immutable receipt.
- **Lost response/crash:** Read Proposal and retry only if still pending.
- **Concurrency:** Races T1X through Proposal and Reservation conditions; one wins. T8E is not eligible while proposal-creation audit is pending.

### T1X — Expiry intent for unfinalized proposal creation

- **Deterministic IDs:** `expiry_id = H("proposal-create-expiry-v1", proposal_id, proposal_state_version, generation, context_digest, decision_deadline)`. `audit_id` is derived from the exact canonical expiry-event payload under Section 7.
- **Transaction actions, in one `TransactWriteItems`:**
  1. **Update Proposal** at its canonical proposal key. Condition: `state = PROPOSAL_AUDIT_PENDING AND state_version = :proposal_version AND proposal_id = :proposal_id AND generation = :generation AND context_digest = :context_digest AND decision_deadline = :deadline AND :now_lower >= :deadline`. Set state to `PROPOSAL_EXPIRED_AUDIT_PENDING`, increment `state_version` once, and store `expiry_id`.
  2. **Update Reservation** at the canonical resource key. Condition: `state = HELD AND state_version = :reservation_version AND proposal_id = :proposal_id AND generation = :generation AND owner_hash = :owner_hash AND context_digest = :context_digest AND reservation_expiry = :deadline`. Set state to `EXPIRY_AUDIT_PENDING`, increment `state_version` once, and store `expiry_id`.
  3. **Put ExpiryIntent** at `EXPIRY#<expiry_id>`. Condition: `attribute_not_exists(PK)`. Store trigger state/version, proposal, generation, owner/context binding, deadline, payload digest and `PENDING` status.
  4. **Put AuditOutbox** at `AUDIT#<audit_id>`. Condition: `attribute_not_exists(PK)`. Store the immutable canonical expiry payload and digest.
- **Writes:** These four actions are atomic. No Decision, Grant or replacement Reservation is created.
- **Lost response/crash:** Strongly read Proposal, Reservation, ExpiryIntent and outbox by deterministic keys. If all show this `expiry_id` and the expected new states, return the committed result. If the original state/version remains and both deterministic Put keys are absent, retry the identical transaction. Any mixed or conflicting state is an integrity incident; do not generate a new ID.
- **Concurrency:** T1F and T1X condition on the same Proposal and Reservation versions; at most one commits.

### T1E — Normal expiry intent for a pending proposal

- **Deterministic IDs:** `expiry_id = H("pending-proposal-expiry-v1", proposal_id, proposal_state_version, generation, context_digest, decision_deadline)`. `audit_id` derives from the immutable expiry payload.
- **Transaction actions:** (1) Update Proposal from `PENDING_APPROVAL` to `EXPIRY_AUDIT_PENDING`, conditioned on exact proposal/version/context/generation/deadline and `:now_lower >= :deadline`; (2) Update Reservation from `HELD` to `EXPIRY_AUDIT_PENDING`, conditioned on exact reservation version/proposal/generation/owner/context and `reservation_expiry = :deadline`; (3) ConditionCheck deterministic Grant key absent; (4) Put ExpiryIntent with `attribute_not_exists(PK)` and exact proposal/generation/deadline/payload digest; (5) Put expiry AuditOutbox with `attribute_not_exists(PK)` and the same payload digest. Five distinct item keys.
- **Writes:** Proposal and Reservation become non-executable expiry-pending; no Grant, Decision or replacement Reservation is created.
- **Lost response/crash:** Strongly read Proposal, Reservation, Grant, ExpiryIntent and outbox. Recover the same expiry ID if committed; retry only if all original versions remain and both deterministic Put keys are absent.
- **Concurrency:** T1E races T2/T4, which require `now_upper < deadline` and the same Proposal/Reservation versions; one transaction wins. T8E is not eligible in this expiry-pending state. A mixed state is an integrity incident.

### T2 - Reserve authenticated approval intent

- **IDs:** `decision_id = H("decision-v1", proposal_id, idempotency_key_hash)`; the approval audit ID derives from the canonical decision payload.
- **Five distinct actions:** (1) Update Proposal PENDING_APPROVAL->APPROVAL_AUDIT_PENDING, exact ID/version/context/generation and `now_upper < decision_deadline`; (2) ConditionCheck Reservation HELD, exact version/proposal/generation/owner/context/deadline; (3) Put authenticated Decision, exact subject/issuer, trusted time, policy version/digest, requested/max/effective TTL, fixed grant expiry and time-model; (4) Put approval AuditOutbox; (5) ConditionCheck immutable active PolicyActivation/GrantTTLPolicy version/digest.
- **Authorization:** A signed authenticated approver assertion binds this proposal/context/generation and the displayed TTL terms. Caller-supplied identity/time/policy is not authority. The trusted service validates that the signed effective expiry equals `decision_time + min(requested_ttl,max_grant_lifetime)` and all bounds are valid.
- **Retry/recovery:** Identical idempotency key and payload recovers the same intent. Conflicting reuse fails. Lost response reads all five items; retry only against original versions and absent deterministic Put keys. Policy activation mismatch aborts all actions and requires a new challenge.
- **Concurrency:** T2/T4/expiry contend on exact Proposal/Reservation versions; at most one commits.

### T3 - Confirm approval and create non-consumable Grant

- **Conditions:** Exact authenticated approval and verified receipt; exact Proposal/Decision/Reservation versions, IDs, owner/generation/context; `now_upper < decision_deadline` and fixed `grant_expires_at`; active TTL policy matches the approved version/digest. T3 copies Decision TTL fields; it never recalculates under changed policy.
- **IDs:** `grant_id = H("iam03b-grant-v1", proposal_id, decision_id, generation, context_digest)`; GrantIssued audit ID/payload use Section 7 canonical H encoding.
- **Nine distinct actions:** (1) Update Proposal to APPROVED at exact state/decision/context/generation/deadline; (2) Update Decision to APPROVAL_CONFIRMED at exact state/subject/policy/TTL/expiry; (3) Update Reservation HELD->APPROVED_HOLD at exact version/proposal/owner/generation/context and bind fixed expiry; (4) Put deterministic Grant in ISSUANCE_AUDIT_PENDING with exact issuer principal/version and GrantIssued key ID/version; (5) ConditionCheck exact approval receipt; (6) ConditionCheck active policy version/digest; (7) Put deterministic GrantIssued AuditOutbox; (8) ConditionCheck explicit ACTIVE IssuerTrustControl at exact version; (9) ConditionCheck explicit ACTIVE AuditKeyTrustControl at exact version. All actions target distinct keys and commit or none; no Grant is available. Missing, stale, pending-quarantine or quarantined trust records fail closed. TQ races T3 on the relevant trust-control item; only one condition succeeds.
- **GrantIssued payload:** Exact Grant/Proposal/Decision IDs; approval receipt ID/digest; canonical resource/account/region/action/context; Reservation ID/owner/generation; policy version/digest; requested/max/effective TTL and exact expiry; trusted decision/issuance time and time model; runtime issuer identity/deployment; canonical payload digest.
- **Retry/crash:** Strongly read all seven items. Recover only the identical pending Grant/outbox/expiry. Retry only if all original versions remain and Grant/outbox keys are absent. Never extend expiry or mint a second Grant.

### T3F - Finalize Grant availability

See the complete eight-action transaction, exact receipt/Reservation/policy/trust conditions and retry rules in Section 15.7; that definition is normative. T3F is the only transition to AVAILABLE and requires `now_upper < grant_expires_at` plus explicit ACTIVE issuer and audit-key trust controls.

### T3X — Fence approval that reaches deadline before finalization

- **Deterministic IDs:** `expiry_id = H("approval-expiry-v1", proposal_id, decision_id, proposal_state_version, decision_state_version, generation, context_digest, decision_deadline)`. `audit_id` derives from the immutable expiry payload.
- **Transaction actions, in one `TransactWriteItems`:**
  1. **Update Proposal.** Condition: `state = APPROVAL_AUDIT_PENDING AND state_version = :proposal_version AND proposal_id = :proposal_id AND decision_id = :decision_id AND generation = :generation AND context_digest = :context_digest AND decision_deadline = :deadline AND :now_lower >= :deadline`. Set `APPROVAL_EXPIRED_AUDIT_PENDING`, increment version once, and store `expiry_id`.
  2. **Update Decision.** Condition: `decision_id = :decision_id AND state = APPROVAL_AUDIT_PENDING AND state_version = :decision_version AND decision = APPROVE AND proposal_id = :proposal_id AND generation = :generation AND context_digest = :context_digest`. Preserve `decision = APPROVE` and its authenticated subject; set `state = APPROVAL_EXPIRED_AUDIT_PENDING` and increment its version once.
  3. **Update Reservation.** Condition: `state = HELD AND state_version = :reservation_version AND proposal_id = :proposal_id AND generation = :generation AND owner_hash = :owner_hash AND context_digest = :context_digest AND reservation_expiry = :deadline`. Set `APPROVAL_EXPIRY_AUDIT_PENDING`, increment version once, and store `expiry_id`.
  4. **ConditionCheck Grant** at the deterministic grant key for this Decision. Condition: `attribute_not_exists(PK)`.
  5. **Put ExpiryIntent** at `EXPIRY#<expiry_id>`. Condition: `attribute_not_exists(PK)`. Store the exact proposal, decision, reservation, deadline and payload-digest bindings.
  6. **Put AuditOutbox** at `AUDIT#<audit_id>`. Condition: `attribute_not_exists(PK)`. Store the immutable expiry payload and digest.
- **Writes:** All six actions commit atomically. The approval intent is retained; no Grant is created. The six actions target six distinct item keys: Proposal, Decision, Reservation, Grant, ExpiryIntent and AuditOutbox.
- **Lost response/crash:** Strongly read Proposal, Decision, Reservation, Grant and deterministic ExpiryIntent/outbox keys. If all show the matching expiry ID and new state versions, treat as committed. Retry only if every original state/version remains and both Put keys are absent. Any mixed state fails closed for operator reconciliation.
- **Concurrency:** T3 requires `now_upper < decision_deadline`, while T3X requires `now_lower >= decision_deadline`; both condition on the same Proposal, Decision and Reservation versions. If the time interval overlaps the deadline, neither proceeds.

### T4 — Reserve authenticated rejection intent

- **Deterministic IDs:** `decision_id = H("decision-v1", proposal_id, idempotency_key_hash)`. The rejection `audit_id` derives from the exact canonical Decision payload.
- **Transaction actions, in one `TransactWriteItems`:**
  1. **Update Proposal.** Condition: `state = PENDING_APPROVAL AND state_version = :proposal_version AND proposal_id = :proposal_id AND generation = :generation AND context_digest = :context_digest AND :now_upper < decision_deadline`. Set `REJECTION_AUDIT_PENDING`, increment `state_version` once, and set `decision_id`.
  2. **ConditionCheck Reservation.** Condition: `state = HELD AND state_version = :reservation_version AND proposal_id = :proposal_id AND generation = :generation AND owner_hash = :owner_hash AND context_digest = :context_digest AND reservation_expiry = :decision_deadline`.
  3. **Put Decision** at `DECISION#<decision_id>`. Condition: `attribute_not_exists(PK)`. Store authenticated subject/issuer references, verified policy/version, `decision = REJECT`, `state = REJECTION_AUDIT_PENDING`, decision time, request ID, idempotency-key hash, proposal/generation/context and state version 1.
  4. **Put AuditOutbox** at `AUDIT#<audit_id>`. Condition: `attribute_not_exists(PK)`. Store the immutable rejection payload and digest.
- **Authorization:** Same trusted authentication and policy checks as T2. The exact Reservation ConditionCheck is atomic with both the Proposal update and Decision Put.
- **Lost response/crash:** Same deterministic-key recovery as T2. A matching committed intent is returned; retry only if the original Proposal version remains and both Put keys are absent.
- **Concurrency:** Once T4 commits, normal expiry cannot overwrite the rejection. T2/T4 race on Proposal state/version, and T4 also proves exact Reservation ownership and version.

### T5 — Finalize rejection

- **Deterministic ID:** `finalization_id = H("rejection-finalize-v1", proposal_id, decision_id, decision_audit_id, proposal_version, decision_version)`.
- **Transaction actions:** (1) Update Proposal, conditioned on `state = REJECTION_AUDIT_PENDING`, exact state version, proposal/decision IDs, generation, context digest and `decision_deadline`; set `REJECTED`, store rejection receipt/finalization IDs, increment version. (2) Update Decision, conditioned on `state = REJECTION_AUDIT_PENDING`, exact state version, `decision = REJECT`, decision/proposal IDs, generation, context digest and authenticated subject reference; set `REJECTED`, store the same receipt/finalization IDs, increment version. (3) ConditionCheck the immutable verified rejection AuditReceipt, requiring exact audit ID, payload digest, event type, decision/subject/proposal IDs, context digest, generation and sink record/version. Three distinct item keys; no Reservation release occurs here.
- **Deadline:** T5 may finalize after `decision_deadline` because T4 accepted and persisted the rejection before its deadline. T5 must not re-evaluate the deadline as permission for a new decision; it validates the accepted intent and receipt.
- **Lost response/crash:** Strongly read Proposal and Decision. If both are `REJECTED` with this finalization ID and receipt, recover success. Retry the identical transaction only if both exact pending versions remain and the same immutable receipt verifies. A mismatched pair or version fails closed.
- **Concurrency:** T5 races T8E on the same Proposal and Decision keys. T5 winning makes T8E ineligible; T8E winning preserves both pending records, allowing T5 to retry against their unchanged versions while the Reservation remains replaced.

### T6 - Atomic one-use Grant consumption and Execution creation

**Authoritative v1.7 action count: ten transaction actions on ten unique logical item keys (requiring ten distinct physical keys in the selected DynamoDB schema).** Each Update, Put, or ConditionCheck is one TransactWriteItems action. The following reads may be performed before the transaction to construct its request or support diagnostics, but they are not transaction actions and do not confer authority: strongly consistent reads of Proposal, Decision, Grant, Reservation, the two AuditReceipt items, immutable PolicyVersion, IssuerTrustControl and AuditKeyTrustControl. The transaction conditions revalidate the state that matters.

| # | Action | Unique item key | Condition / write |
|---|---|---|---|
| 1 | Update Grant | GRANT#<grant_id> | AVAILABLE at exact version; proposal/decision/resource/action/context/owner/generation/policy/TTL/receipt bindings match; now_upper < grant_expires_at. Set CONSUMED and bind exact execution ID; increment version. |
| 2 | ConditionCheck Proposal | PROPOSAL#<proposal_id> | APPROVED at exact version, proposal ID, decision ID, context digest and generation. |
| 3 | Update Reservation | RESERVATION#<canonical_resource_key> | APPROVED_HOLD at exact version with exact proposal, owner hash, generation, context digest and grant expiry. Set EXECUTING, bind execution ID and increment version. |
| 4 | Put Execution | EXECUTION#<execution_id> | attribute_not_exists(PK); create unique CLAIM_AUDIT_PENDING record bound to Grant/Proposal/Decision/context/generation. |
| 5 | ConditionCheck approval AuditReceipt | AUDIT_RECEIPT#<approval_audit_id> | VERIFIED; exact event ID, payload digest, decision/approver/proposal/context/generation and sink version. |
| 6 | ConditionCheck GrantIssued AuditReceipt | AUDIT_RECEIPT#<grant_issued_audit_id> | VERIFIED; exact Grant/Decision/Proposal/resource/action/context/generation/policy/expiry/issuer binding and sink version. Domain-separated event identity must make this key different from action 5. |
| 7 | ConditionCheck immutable PolicyVersion | POLICY_VERSION#<policy_version> | Exact policy digest, TTL limits and calculation version copied into Decision/Grant. This is one immutable version item, not a second check of a mutable active pointer. |
| 8 | Put claim AuditOutbox | AUDIT#<claim_audit_id> | attribute_not_exists(PK); deterministic immutable claim payload and digest. |
| 9 | ConditionCheck IssuerTrustControl | TRUST#ISSUER#<canonical_principal_id>#<issuer_version> | Exact issuer principal/version recorded in Grant; status explicitly ACTIVE at exact expected state version. |
| 10 | ConditionCheck AuditKeyTrustControl | TRUST#AUDIT_KEY#<key_id>#<key_version> | Exact GrantIssued signing key ID/version recorded in Grant; status explicitly ACTIVE at exact expected state version. |

All ten keys must be distinct in the selected physical table/key schema. Prefixes and domain-separated identifiers must prevent key aliasing. DynamoDB rejects a transaction if any two actions address the same item, including a ConditionCheck and an Update targeting one item. The current service limit is up to 100 transaction actions/items and 4 MB aggregate transaction data; T6 uses ten actions and is below the action-count limit. These limits do not relax unique-item requirements. See [DynamoDB TransactWriteItems](https://docs.aws.amazon.com/amazondynamodb/latest/APIReference/API_TransactWriteItems.html).

**Bindings and fail-closed conditions:** Grant, Decision, Proposal, authenticated approver, resource/account/region/action/desired context, reservation owner/generation, policy version/digest, requested/maximum/effective TTL, exact expiry, and both receipt references must agree. ISSUANCE_AUDIT_PENDING, REVOCATION_AUDIT_PENDING, REVOKED, expired, consumed, unknown or mismatched Grant fails before claim.

**Atomicity/recovery:** All ten commit or none; no external AWS resource operation occurs here. A lost response is resolved by strongly reading all participants. Report success only if the exact Grant is CONSUMED by this Execution, Reservation is EXECUTING for the same proposal/generation/context, both exact trust controls remain ACTIVE at the checked versions, and deterministic Execution/outbox records match. Retry only the byte-identical transaction with the same deterministic IDs and ClientRequestToken while exact preconditions remain. Never restore or reissue a Grant. TQ and T6 serialize through the two TrustControl records; T7/T13 still contend on Grant and Reservation versions. T6 does not call S3.
### T6F — Authorize execution after claim audit

- **Items:** Update Execution; condition-check verified claim AuditReceipt; condition-check Grant and Reservation.
- **Conditions:** Execution `CLAIM_AUDIT_PENDING`, exact grant/execution/context/generation; Grant `CONSUMED` by this execution; Reservation `EXECUTING`; receipt binds claim payload.
- **Writes:** Execution becomes `READY`; persist receipt reference.
- **Lost response/crash:** Read Execution and retry if pending.
- **Concurrency/dispatch:** No worker may dispatch before `READY`. Only the execution dispatcher role can claim the dispatch record.

### T7 - Fence expired, unclaimed Grant

See the complete nine-action pending-or-available expiry transaction, exact receipt and Reservation checks, deterministic ExpiryIntent/outbox and crash recovery in Section 15.10; that definition is normative. It requires `now_lower >= grant_expires_at`; T3F/T6 require future validity. Audit outage keeps Grant non-consumable and Reservation held. T12-G/T11/T12-R are required before reacquisition.

### T8N — Normal reacquisition after terminal release

- **Deterministic IDs:** New proposal ID derives from event key, persisted next sequence/attempt ID and context digest. `audit_id` is derived from the exact new-proposal event payload. The release ID and receipt ID are copied from the finalized old Reservation, never regenerated. Transaction request ID derives from the same persisted attempt and all expected prior versions.
- **Receipt retention:** Release AuditReceipt items have no TTL and are retained indefinitely as authorization/recovery evidence. They are not deleted or replaced after T8N. Before submitting the transaction, the trusted caller strongly reads and validates the receipt signature or authoritative sink lookup and all payload bindings; the transaction then ConditionChecks the exact immutable receipt key/status/digests. If the exact receipt is missing, inaccessible, expired under an external retention policy, or fails verification, T8N fails closed. No alternate receipt, status flag or regenerated ID is accepted.
- **Transaction actions, in one `TransactWriteItems`:**
  1. **Update Reservation** at the canonical resource key. Condition: `state = RELEASED AND state_version = :released_version AND proposal_id = :old_proposal_id AND generation = :old_generation AND owner_hash = :old_owner_hash AND context_digest = :old_context_digest AND release_audit_id = :release_audit_id AND release_payload_digest = :release_payload_digest`. Set `state = HELD`, `proposal_id = :new_proposal_id`, `generation = :old_generation + 1`, new owner/context/deadline, clear prior release fields and increment `state_version` once.
  2. **ConditionCheck release AuditReceipt** at `AUDIT_RECEIPT#<release_audit_id>`. Require `status = VERIFIED`, exact `audit_id`, exact `payload_digest`, `event_type = RESERVATION_RELEASE`, exact release ID, old proposal ID/generation/owner/context, release event ID and immutable sink record/version binding. Receipt has no TTL.
  3. **ConditionCheck terminal AuditReceipt** for the old proposal/decision/grant/execution terminal event. Require verified status and exact event/object IDs, payload digest, context digest and generation.
  4. **ConditionCheck Proposal** at the old proposal key for exact terminal state/version, proposal ID, generation and context digest. Allowed states are `REJECTED` after rejection, `EXPIRED` after proposal/approval expiry, or `APPROVED` for grant-expiry/revocation/execution release.
  5. **ConditionCheck Decision**, for every decision-bearing path (rejection, approval expiry, grant expiry, revocation or execution), requiring the exact key, terminal or immutable approved state, decision ID, proposal/generation/context and expected state version. It is absent only for proposal creation/expiry paths that never created a Decision.
  6. **ConditionCheck Grant**, path-specific: require absent when no grant was issued; `EXPIRED` after T12-G for grant expiry; `REVOKED` after T13F for revocation; or `CONSUMED` by the exact terminal execution for execution release. Never accept `ISSUANCE_AUDIT_PENDING`, `AVAILABLE`, `REVOCATION_AUDIT_PENDING`, `GRANT_EXPIRY_AUDIT_PENDING` or unknown state.
  7. **ConditionCheck Execution**, path-specific: require absent when no execution existed, or the exact audit-finalized terminal Execution. Never accept `CLAIM_AUDIT_PENDING`, `READY`, dispatch states or `OUTCOME_UNKNOWN`.
  8. **Update Event** with condition `state_version = :event_version AND proposal_sequence = :old_sequence AND payload_digest = :event_digest`; set the new proposal reference/sequence and increment its version once.
  9. **Update EventIdempotency** with condition on exact event key, payload digest, prior sequence and state version; persist the new attempt ID/sequence and proposal ID.
  10. **Put Proposal** at `PROPOSAL#<new_proposal_id>`. Condition: `attribute_not_exists(PK)`. Create `PROPOSAL_AUDIT_PENDING` at the new generation.
  11. **Put AuditOutbox** at `AUDIT#<new-proposal-audit-id>`. Condition: `attribute_not_exists(PK)`. Store the immutable proposal-creation payload.
- **Writes/action count:** Ten actions when no Decision exists; eleven when the decision-bearing path includes its Decision ConditionCheck. Revocation uses eleven actions. All action keys are distinct. The Reservation Update is the only action that increments its generation. No item receives both an Update and ConditionCheck.
- **Lost response/crash:** Strongly read Reservation, Event, EventIdempotency and deterministic new Proposal/outbox keys. If all show the same new proposal ID and `old_generation + 1`, recover success. If the exact old Reservation remains `RELEASED` at `:released_version` and deterministic Put keys are absent, retry the identical transaction. If receipt is unavailable/invalid or any conflicting state is seen, fail closed; never increment or retry with a new ID.
- **Concurrency:** T8N is eligible only after T12-R has set the old Reservation to `RELEASED`; T8E is eligible only in its listed pending Proposal/Decision states while the Reservation is not released. Their state preconditions are mutually exclusive, so they are not a direct race. T8N retries recover the same generation and proposal and cannot increment twice.

### T8E — Authorized early recovery and takeover

- **Prerequisite:** T8E is exceptional recovery, not normal expiry. It requires a separately authenticated recovery principal, policy authorization, documented reason, approval of the recovery request under deployment policy, and a verified authorization receipt before replacement is installed. The receipt binds recovery principal/issuer, reason, old proposal/generation/owner/context, resource identity, requested replacement context, idempotency key and payload digest.
- **Deterministic recovery ID:** `recovery_id = H("reservation-recovery-v1", recovery_key_hash, old_proposal_id, old_generation, old_owner_hash, old_context_digest, replacement_context_digest, recovery_payload_digest)`. `new_proposal_id = H("recovery-proposal-v1", recovery_id, next_event_sequence)`. Recovery and new-proposal audit IDs derive from their exact canonical payloads. Reuse of a recovery key with changed content fails.
- **Items:** Exact transaction actions are enumerated below; no action uses the same item key twice.
- **Canonical item keys:** Old Proposal `PROPOSAL#<old_proposal_id>`; Reservation `RESERVATION#<resource_key>`; replacement Proposal `PROPOSAL#<new_proposal_id>`; old Decision where present; Grant and Execution absence keys; RecoveryRequest `RECOVERY#<recovery_id>`; Event and EventIdempotency keys; distinct recovery/proposal AuditOutbox keys; verified authorization receipt key.
- **Transaction actions:** (1) Update Reservation, conditioned on exact old state/version/proposal/generation/owner/context and recovery-eligible state; set replacement proposal ID, `generation = old_generation + 1`, new owner/context/deadline and `HELD`, increment version once. (2) Supersedable-proposal path: Update old Proposal with condition `state = :old_state AND state_version = :old_proposal_version AND proposal_id = :old_proposal_id AND generation = :old_generation AND context_digest = :old_context_digest`; set `SUPERSEDED_AUDIT_PENDING`, recovery ID and increment version. Rejection-preservation path instead uses a single ConditionCheck on that Proposal requiring exact `REJECTION_AUDIT_PENDING`, decision ID, generation/context/version; it does not update Proposal. These alternatives are never both used. (3) ConditionCheck Decision if present for exact ID/proposal/generation/context/version and pending state; rejection path requires `decision = REJECT`. (4) ConditionCheck Grant key with `attribute_not_exists(PK)`. (5) ConditionCheck Execution key with `attribute_not_exists(PK)`. (6) ConditionCheck verified recovery authorization receipt for exact ID/digest/principal/policy/reason/old and replacement context/recovery ID. (7) Put RecoveryRequest at its deterministic key with `attribute_not_exists(PK)`, state `RECOVERY_AUDIT_PENDING`, old/new generations and payload digest. (8) Update Event with condition `event_key = :event_key AND payload_digest = :event_digest AND state_version = :event_version AND proposal_sequence = :old_sequence AND lease_epoch = :expected_epoch`; link replacement proposal and increment sequence/version once. (9) Update EventIdempotency with condition `event_key = :event_key AND payload_digest = :event_digest AND state_version = :idem_version AND proposal_sequence = :old_sequence`; persist recovery ID and new proposal ID. (10) Put replacement Proposal with `attribute_not_exists(PK)`, state `PROPOSAL_AUDIT_PENDING`, new context/generation. (11) Put takeover AuditOutbox with `attribute_not_exists(PK)`. (12) Put new-proposal AuditOutbox with `attribute_not_exists(PK)`.
- **Action count:** Eleven actions when no Decision exists; twelve when the optional Decision ConditionCheck is present. The old-Proposal Update is replaced by a ConditionCheck on the rejection-preservation path, so the count is unchanged. All item keys are distinct. No Grant or Execution item is created or changed.
- **Conditions:** Old Proposal must be `PENDING_APPROVAL` or `APPROVAL_AUDIT_PENDING` for the supersedable path, or `REJECTION_AUDIT_PENDING` for the rejection-preservation path. Proposal-creation and expiry-pending states are ineligible: their own audit lifecycle must finalize, then T11/T12-R must release the Reservation before normal T8N reacquisition. This avoids orphaning an outstanding creation/expiry intent. Proposal, Reservation, Event, Decision and EventIdempotency versions and IDs must match the recovery request. Grant and Execution keys must be absent. Recovery authorization receipt and replacement authorization evidence must be valid. `APPROVED`, terminal, executing or uncertain states are ineligible.
- **Writes:** Replace Reservation ownership and increment generation once; supersedable old Proposal becomes `SUPERSEDED_AUDIT_PENDING`; create replacement Proposal as `PROPOSAL_AUDIT_PENDING`; persist RecoveryRequest and deterministic outboxes. For a pending rejection, Reservation changes but Proposal/Decision remain rejection-pending.
- **Lost response/crash:** Strongly read RecoveryRequest, old/new Proposal, Reservation and deterministic outboxes. If the same recovery ID and `old_generation + 1` are present, recover that result. Retry only when all old versions remain and all deterministic Put keys are absent. Mixed state is an integrity incident; never generate a new recovery ID.
- **Concurrency:** T8E races T3/T3X on Proposal and Reservation and races T5 on the rejection Proposal/Decision. Exact state/version conditions make one side of each overlapping transition fail. If T8E wins for a pending rejection, it replaces Reservation while preserving Proposal/Decision and T5 may still finalize the historical rejection; the old-generation T11 release then fails its Reservation condition. If T5 wins first, T8E is ineligible and normal T11/T12-R release must complete before T8N. T8N is not concurrently eligible with T8E because it requires a T12-R-finalized `RELEASED` Reservation. T12-S finalizes only the historical RecoveryRequest/Proposal/Decision and never mutates the replacement Reservation.
- **Audit ordering:** Recovery authorization receipt is verified before T8E. T8E writes an outbox for the actual takeover; T12-S requires its verified receipt and all outstanding decision-intent receipts required by policy. The new Proposal remains non-executable until its own T1F audit finalization. Rejection remains eligible for T5 independently.

### T9I — Persist and audit action intent before external dispatch

- **Transaction actions:** (1) Update Execution from `READY`, conditioned on exact execution/state version, consumed grant/execution IDs, proposal ID, owner ID/epoch, generation and context/action digests; set `ACTION_AUDIT_PENDING`, persist deterministic intent ID and increment version. (2) ConditionCheck `DISPATCH#<execution_id>` absent. (3) Put action-intent AuditOutbox at its deterministic key with `attribute_not_exists(PK)` and canonical payload digest. Three distinct item keys.
- **Crash/retry:** Recover the same intent and outbox after a lost response; retry only if exact Execution pre-state/version remains and Dispatch/outbox keys are absent. No AWS request has yet been issued.
- **Concurrency:** Duplicate intent requests serialize on Execution version. T9C also independently requires `DISPATCH_READY`, exact version, and unique Dispatch Put; T9I’s Dispatch absence check is an additional atomic precondition, not the sole duplicate-dispatch control.

### T9F — Enable one dispatch after action-intent audit

- **Items:** Update Execution; condition-check verified action-intent AuditReceipt; condition-check Reservation.
- **Conditions:** Exact execution/context/action/generation and reservation `EXECUTING`; receipt verified and payload-bound.
- **Writes:** Execution becomes `DISPATCH_READY`; save receipt reference.
- **Crash/retry:** Read and retry if still pending. No S3 request before this state.

### T9C — Claim the single dispatch

- **Receipt rule:** A verified dispatch-claim AuditReceipt and T9CF finalization are mandatory before any external API attempt. T9C itself never authorizes or invokes AWS.
- **Deterministic IDs:** `dispatch_id = execution_id`; `audit_id` derives from the exact claim payload, including owner hash/epoch, execution ID, generation and action/context digests.
- **Transaction actions, in one `TransactWriteItems`:**
  1. **Update Execution.** Condition: `state = DISPATCH_READY AND state_version = :execution_version AND execution_id = :execution_id AND attribute_not_exists(dispatch_id) AND generation = :generation AND context_digest = :context_digest AND action_digest = :action_digest`. Set `DISPATCH_CLAIM_AUDIT_PENDING`, increment version once, and persist the unique dispatch owner ID/epoch and `audit_id`.
  2. **ConditionCheck Reservation.** Require `state = EXECUTING`, exact `state_version`, execution/proposal IDs, owner hash, generation and context digest.
  3. **Put immutable Dispatch** at `DISPATCH#<execution_id>`. Condition: `attribute_not_exists(PK)`. Store dispatch/owner IDs and epoch, generation, execution/context/action digests, claim payload digest and audit ID.
  4. **Put DispatchPermit** at `DISPATCH_PERMIT#<execution_id>`. Condition: `attribute_not_exists(PK)`. Store exact dispatch/owner/epoch/generation bindings, `permit_state = UNUSED`, version 1 and the attempt-slot ID.
  5. **Put AuditOutbox** at `AUDIT#<audit_id>`. Condition: `attribute_not_exists(PK)`. Store the immutable dispatch-claim event.
- **Writes:** The five actions commit atomically. Exactly one immutable Dispatch and one initially unused DispatchPermit can exist per execution.
- **Lost response/crash:** Strongly read Execution, Reservation, Dispatch, DispatchPermit and outbox. If the claim is committed, recover the same claim; do not make a new claim. If all pre-state versions remain and deterministic Put keys are absent, retry the identical transaction. A mixed state is an incident and fails closed.
- **Audit delivery/recovery:** Deliver the same `audit_id` and byte-identical payload on retries. Resolve lost sink acknowledgements by authoritative lookup of that same ID. The verifier validates the sink record and persists an immutable verified AuditReceipt. No external API call occurs while delivery, verification or receipt persistence is pending or unavailable.
- **Concurrency:** Queue/Step Functions duplicates race on the Execution version and unique Dispatch key; only one claim can commit. A retry can recover a claim but cannot create or authorize another one.

### T9CF — Finalize the audited dispatch claim

- **One-shot protocol:** `attempt_id = H("dispatch-attempt-v1", dispatch_id, owner_id, owner_epoch)`. T9CF is called once by one worker invocation with a unique transaction request token; SDK retries and reuse of a prior request token are disabled. A repeat invocation uses a new request token and fails the `UNUSED` condition below. A successful response is a transient permission for that invocation only; the permission is not returned by status or recovery reads. If the commit response is lost, no retry is allowed to treat the existing `PERMIT_CONSUMED` state as new permission. Mark the operation uncertain and do not send. This sacrifices availability to prevent a recovered authorization from being replayed.
- **Transaction actions, in one `TransactWriteItems`:**
  1. **Update Execution.** Condition: `state = DISPATCH_CLAIM_AUDIT_PENDING AND state_version = :execution_version AND execution_id = :execution_id AND dispatch_id = :execution_id AND owner_id = :owner_id AND owner_epoch = :owner_epoch AND generation = :generation AND context_digest = :context_digest AND action_digest = :action_digest`. Set `DISPATCH_AUTHORIZED`, persist the unique `attempt_id` and verified receipt reference, and increment version once. DispatchPermit remains authoritative for permit consumption.
  2. **Update DispatchPermit** at `DISPATCH_PERMIT#<execution_id>`. Condition: exact dispatch/execution/owner/epoch/generation binding, `permit_state = UNUSED` and expected permit version. Set `PERMIT_CONSUMED`, store `attempt_id` and increment version once. No second T9CF call can satisfy this condition.
  3. **ConditionCheck immutable Dispatch.** Require exact dispatch/execution/owner/epoch/generation/context/action/claim digest.
  4. **ConditionCheck Reservation.** Require `EXECUTING` and exact reservation version, proposal ID, execution ID, owner hash, generation and context digest.
  5. **ConditionCheck AuditReceipt** at `AUDIT_RECEIPT#<audit_id>`. Require `VERIFIED` and exact audit ID, payload digest, event type, dispatch/execution IDs, owner ID/epoch, generation, context/action digests and sink record/version.
- **Actions:** Five distinct transaction items: Execution, DispatchPermit, immutable Dispatch, Reservation and AuditReceipt. No item receives multiple actions.
- **Lost response/crash:** A retry cannot treat `PERMIT_CONSUMED` as a new permission. Strongly read Execution and DispatchPermit for diagnosis. If the permit is `UNUSED` and Execution remains claim-audit-pending, no call is authorized; leave it pending and do not retry T9CF. If the permit is `PERMIT_CONSUMED`, do not call S3 based on the read; T10R records `OUTCOME_UNKNOWN` with an audit event, and no retry is permitted. A process that received the original successful response may make one application-level attempt, but the external call cannot be atomically coupled to the transaction.
- **Audit outage:** Keep `DISPATCH_CLAIM_AUDIT_PENDING`; do not call AWS, expire the claim into a new owner, or delete its outbox. Retry delivery/verification under the same ID and payload; T9CF runs only after the receipt is verified.
- **External call rule:** Only the exact owner invocation that received the first successful T9CF response may attempt one application-level API call. The authorization state is not proof of send. A returned AWS request ID/response is persisted by T10R as evidence; no response or a crash around the call is `OUTCOME_UNKNOWN`. Disable application, SDK, queue and workflow retries for the mutation. A stale pause or uncertain send never enables another call or reusable permit.
- **Concurrency:** T9CF transactions race on Execution and Dispatch versions; only one consumes the permit. T10/reconciliation cannot make Execution terminal while the owner may still issue the external call.

**External-operation boundary:** The AWS call is not part of any DynamoDB transaction. The durable one-shot permit prevents a later application invocation from obtaining a second dispatch authorization, but it cannot prove whether a call was actually sent, atomically consume permission at S3, or fence a worker that pauses after receiving the permit and later resumes. Do not claim exactly-once external execution or complete stale-worker fencing. Keep the Reservation fenced, do not reassign the owner, and never automatically redispatch after an ambiguous result. Any future LIVE design must resolve or explicitly accept this residual risk; LIVE remains disabled.

### T10 — Record and finalize outcome

- **Deterministic IDs:** `outcome_id = H("execution-outcome-v1", execution_id, dispatch_id, outcome_type, evidence_digest, owner_epoch)`; audit ID derives from the exact canonical outcome payload. The persisted owner epoch and expected versions are part of the operation ID.
- **T10R transaction actions for a definitive response:** (1) Update Execution from `DISPATCH_AUTHORIZED` to `SUCCESS_AUDIT_PENDING` or `FAILURE_AUDIT_PENDING`, conditioned on exact execution/state version, dispatch/attempt/owner/epoch, grant/proposal IDs, generation and context/action digests; persist the AWS request ID, response/evidence digest and outcome ID. (2) ConditionCheck Reservation is still `EXECUTING` at its exact version and bound to the same execution/proposal/owner/generation/context. (3) Put deterministic outcome AuditOutbox with `attribute_not_exists(PK)`. Three distinct keys.
- **T10R transaction actions for DRY_RUN:** Update Execution from `READY` to `DRY_RUN_OUTCOME_AUDIT_PENDING`, ConditionCheck the exact `EXECUTING` Reservation, and Put the deterministic dry-run outcome outbox. No S3 write is made.
- **T10R transaction actions for ambiguity:** Update Execution from `DISPATCH_AUTHORIZED` to `OUTCOME_UNKNOWN`; ConditionCheck exact `DispatchPermit = PERMIT_CONSUMED` and attempt/owner/epoch/generation/version; ConditionCheck exact Reservation remains `EXECUTING`; Put deterministic uncertainty AuditOutbox. Four distinct keys. If the permit is `UNUSED`, do not authorize a call and leave the claim pending; never reset or consume it in recovery. This path does not release Reservation.
- **Authorized actors:** The recorded execution owner may persist its own definitive response. A designated reconciler may record `OUTCOME_UNKNOWN` or evidence-based reconciliation only under the defined recovery policy; it is read-only against S3 for uncertain external operations. No caller can submit an arbitrary terminal outcome.
- **T10F transaction:** Update Execution from the exact outcome-pending state/version to `DRY_RUN_COMPLETED`, `EXECUTION_VERIFIED` or `EXECUTION_FAILED`; ConditionCheck the exact immutable verified outcome/verification AuditReceipt; ConditionCheck Reservation remains `EXECUTING` for the same execution/proposal/owner/generation/context. Three distinct keys. Terminalization requires evidence digest, outcome type and all resource/context bindings to match the receipt.
- **Lost response/crash:** Strongly read Execution, Reservation, DispatchPermit and deterministic outbox/receipt keys. Recover only the matching committed outcome. Retry the identical operation only while every exact pre-state/version remains and the outbox key is absent. A conflicting or ambiguous external outcome remains `OUTCOME_UNKNOWN`; no automatic S3 retry, permit reset, reservation release or replacement is allowed.
- **Concurrency:** Outcome recording and reconciliation condition on the same Execution and Reservation versions. T10F cannot terminalize while a worker can still issue an external operation; the stale-worker limitation in §5.3 remains.

For future external execution, `OUTCOME_UNKNOWN` may be moved by a designated reconciler to `RECONCILIATION_PENDING`. That actor is read-only against AWS and may record observed target configuration or evidence that an operation was not applied. Inconclusive evidence leaves the execution unknown. No actor blindly retries the S3 mutation. A subsequent attempt requires a new proposal and approval.

### T11 — Release reservation after audited terminal result

- **Deterministic IDs:** `release_id = H("reservation-release-v1", bucket_key, proposal_id, generation, owner_hash, context_digest, terminal_receipt_id, terminal_payload_digest)`. `release_audit_id` derives from the exact canonical release-event payload.
- **Prerequisite:** The applicable Proposal/Decision/Grant/Execution terminal state must already be finalized by its required T5/T10/T12 transaction, with its immutable terminal receipt verified. T11 does not itself declare the underlying operation terminal.
- **Path-specific pre-state and authority checks:** The Reservation update always requires exact canonical resource key, `state_version`, old proposal ID, generation, owner hash and context digest. It must also match the path pre-state below. Each listed record is a separate `ConditionCheck` on its exact key, expected state/version, proposal/decision/grant/execution IDs, generation and context digest; an audit receipt is separately checked as described below.
  Canonical keys are `RESERVATION#<resource_key>`, `PROPOSAL#<proposal_id>`, `DECISION#<decision_id>`, `GRANT#<grant_id>`, `EXECUTION#<execution_id>`, `EXPIRY#<expiry_id>`, `AUDIT_RECEIPT#<audit_id>` and `AUDIT#<release_audit_id>`; each is included only for the selected path and appears once.
  - **Proposal creation or normal expiry:** Reservation `EXPIRY_AUDIT_PENDING`; check Proposal `EXPIRED` and ExpiryIntent `AUDIT_CONFIRMED` for the same expiry ID/generation/context.
  - **Approval expiry:** Reservation `APPROVAL_EXPIRY_AUDIT_PENDING`; check Proposal `EXPIRED`, Decision `APPROVAL_EXPIRED`, and ExpiryIntent `AUDIT_CONFIRMED` for the same expiry ID/generation/context.
  - **Rejection:** Reservation `HELD`; check Proposal `REJECTED` and Decision `REJECTED` for the same decision/proposal/generation/context.
  - **Grant expiry:** Reservation `GRANT_EXPIRY_AUDIT_PENDING`; check Proposal `APPROVED`, Decision `APPROVAL_CONFIRMED`, Grant `EXPIRED`, and grant ExpiryIntent `AUDIT_CONFIRMED`, all at their exact versions and bound to this grant/generation/context.
  - **Grant revocation:** Reservation `REVOKED_HOLD`; check Proposal `APPROVED`, Decision `APPROVAL_CONFIRMED`, Grant `REVOKED`, RevocationIntent `AUDIT_CONFIRMED`, and the exact GrantRevoked receipt, all at exact versions and bound to the same grant/generation/context. The revocation is terminal for this Grant; T11 cannot make it available. The historical GrantIssued receipt reference is retained but is not required to verify/release a grant revoked due to issuer or audit-key compromise.
  - **Execution outcome:** Reservation `EXECUTING`; check Proposal `APPROVED`, Decision `APPROVAL_CONFIRMED`, Grant `CONSUMED` by this exact execution, and Execution `DRY_RUN_COMPLETED`, `EXECUTION_VERIFIED` or `EXECUTION_FAILED`, each at its exact version and bound to proposal/grant/execution/generation/context. `OUTCOME_UNKNOWN` and every nonterminal state are ineligible.
  - **Supersession:** T8E installs the replacement Reservation atomically and T12-S finalizes historical records. T11 does not release or modify a superseded Reservation and is not used for this path.
- **T11 actions, in one `TransactWriteItems`:** (1) Update Reservation, setting `RELEASE_AUDIT_PENDING`, incrementing state version once, and persisting deterministic release ID, release audit ID/payload digest, terminal receipt ID and old identity/version; (2) one distinct ConditionCheck for each authority record in the selected path (Proposal, Decision, Grant, Execution, ExpiryIntent and/or RevocationIntent, as applicable); (3) ConditionCheck each distinct required terminal AuditReceipt exactly once, including the designated terminal receipt and any additional prerequisite receipt such as GrantIssued; (4) Put release AuditOutbox at `AUDIT#<release_audit_id>` with `attribute_not_exists(PK)`, exact old Reservation identity/version and terminal receipt bindings. Receipt keys listed in a path are not checked a second time by the generic terminal-receipt clause.
- **Action counts and key uniqueness:** Proposal/normal expiry: 5 actions (Reservation update + Proposal and ExpiryIntent checks + terminal receipt check + outbox put). Approval expiry: 6. Rejection: 5. Grant expiry: 7. Grant revocation: 7 (Reservation update + Proposal/Decision/Grant/RevocationIntent checks + GrantRevoked receipt check + release outbox put). Execution: 7. Every action uses a distinct item key; each path has one Reservation update and one release outbox put. No supersession path is permitted in T11.
- **Writes:** All path-specific actions commit atomically. Reservation is non-authorizing but not yet `RELEASED`; generation history is retained. No replacement is installed.
- **Audit delivery and receipt:** Deliver the same release audit ID and byte-identical payload on retries. Resolve a lost sink acknowledgement by authoritative lookup of that same ID. Only the trusted verifier may persist an immutable verified AuditReceipt. No manual confirmed flag or direct Reservation edit substitutes for it.
- **Lost response/crash:** Strongly read Reservation and deterministic outbox/receipt keys. If Reservation is `RELEASE_AUDIT_PENDING` with the same release ID/digest, continue the same delivery/verification lifecycle. If its exact pre-state version remains and the outbox key is absent, retry the same T11 transaction. Mixed state is an incident; do not generate a new release ID.
- **Concurrency:** Concurrent T11 calls condition on the same Reservation and authority-record versions and unique outbox key; one release intent wins. A stale release cannot affect a replacement generation. For rejection, T11 runs only after T5; if T8E won first, Reservation no longer matches `HELD` and T11 fails without releasing the replacement.

### T12 — Audit-gated finalizers

Each T12 variant updates only its target lifecycle records and condition-checks immutable, verified receipts. A finalizer must first independently validate receipt authenticity, payload bytes/digest, object bindings and sink record identity; the transaction then condition-checks the receipt item’s exact ID/digest/status. A Boolean confirmation is insufficient.

- **T12-P (proposal creation/normal expiry):** `finalization_id = H("proposal-expiry-finalize-v1", proposal_id, expiry_id, required_receipt_digests, proposal_version)`. Actions: Update Proposal from `PROPOSAL_EXPIRED_AUDIT_PENDING` or `EXPIRY_AUDIT_PENDING` to `EXPIRED`; Update ExpiryIntent from `PENDING` to `AUDIT_CONFIRMED`; ConditionCheck verified expiry AuditReceipt; ConditionCheck verified proposal-creation receipt when one was accepted. If creation delivery was unresolved, the expiry receipt must explicitly bind the unresolved attempt and full proposal/context digest instead. Each key is distinct. Conditions bind proposal/expiry IDs, state versions, context/generation and receipt IDs/digests. Late creation evidence never reopens Proposal. Lost response is resolved by strong reads and retry at the same versions/ID.
- **T12-A (approval expiry):** `finalization_id = H("approval-expiry-finalize-v1", proposal_id, decision_id, expiry_id, receipt_digests, versions)`. Actions: Update Proposal; Update Decision; Update ExpiryIntent; ConditionCheck verified approval-intent AuditReceipt; ConditionCheck verified expiry AuditReceipt; ConditionCheck deterministic Grant key absent. Require Proposal and Decision both `APPROVAL_EXPIRED_AUDIT_PENDING`, exact versions/context/generation/deadline/expiry ID, and `now_lower >= decision_deadline`. Set Proposal `EXPIRED`, Decision `APPROVAL_EXPIRED`, and ExpiryIntent `AUDIT_CONFIRMED`; no Grant is created. Six distinct keys. Lost response recovers only the same state; any Grant found is an integrity incident and blocks finalization.
- **T12-G (grant expiry):** Six distinct actions: Update Grant from `GRANT_EXPIRY_AUDIT_PENDING` to `EXPIRED`; Update ExpiryIntent to `AUDIT_CONFIRMED`; ConditionCheck exact verified GrantIssued receipt; ConditionCheck exact grant-expiry receipt; ConditionCheck Proposal `APPROVED` at exact version/context/generation; ConditionCheck Reservation remains `GRANT_EXPIRY_AUDIT_PENDING` at exact version/proposal/owner/generation/context/expiry. Require exact Grant/expiry IDs and payload digest plus `now_lower >= grant_expires_at`. Proposal remains `APPROVED`; Reservation remains fenced for T11/T12-R. Lost response recovers only identical state/receipt/finalization ID.
- **T12-S (supersession/recovery):** `finalization_id = H("supersession-finalize-v1", recovery_id, path, sorted_required_receipt_digests, expected_versions)`. Every path updates RecoveryRequest from `RECOVERY_AUDIT_PENDING` to `AUDIT_CONFIRMED` at its exact version/recovery ID/old and new generation, and condition-checks the separately verified recovery-authorization receipt and takeover-completion receipt. The remaining actions are path-specific:
  - **Superseded PENDING_APPROVAL (no Decision):** Update old Proposal from `SUPERSEDED_AUDIT_PENDING` to `SUPERSEDED` at exact proposal/version/generation/context/recovery ID; Update RecoveryRequest; ConditionCheck recovery-authorization receipt; ConditionCheck takeover-completion receipt. Four distinct actions.
  - **Superseded APPROVAL_AUDIT_PENDING:** Same two Updates; additionally Update the exact Decision from `APPROVAL_AUDIT_PENDING` to `CANCELLED_SUPERSEDED_AUDIT_CONFIRMED`; ConditionCheck the exact approval-intent AuditReceipt. Six distinct actions. All updates bind decision/proposal IDs, state versions, generation, context and recovery ID.
  - **Preserved REJECTION_AUDIT_PENDING:** Update RecoveryRequest; ConditionCheck exact old Proposal and Decision keys/versions, both still `REJECTION_AUDIT_PENDING` with `decision = REJECT`; ConditionCheck the verified rejection-intent AuditReceipt.
  - **Preserved REJECTED after T5:** Update RecoveryRequest; ConditionCheck exact old Proposal and Decision keys/versions, both `REJECTED` with the same decision/proposal/generation/context; ConditionCheck the same verified rejection-intent AuditReceipt that T5 used. T5 has no separate terminal outbox; its atomic Proposal/Decision transition plus this immutable receipt is the defined evidence.
  Both rejection-preservation variants have six distinct actions. The rejection Proposal/Decision are not mutated by T12-S; T5 may win before or after T12-S, but T12-S must use the matching state/version and receipt set. Each receipt is a distinct item key; no item is both updated and condition-checked in one transaction. The transaction never accesses the replacement Proposal or Reservation. A mismatched Proposal/Decision pair, missing receipt, invalid signature/payload, or changed version fails closed. Lost response is resolved by reading old Proposal/Decision/RecoveryRequest and the exact path receipt keys; retry only with the same finalization ID and pre-state versions.
- **T12-R (release finalization):**
  - **Deterministic finalization ID:** Derived from `release_id`, release audit ID and expected Reservation state version.
  - **Common actions:** (1) Update Reservation, conditioned on `RELEASE_AUDIT_PENDING`, exact pending version/release ID/release audit ID/payload digest and exact old proposal/generation/owner/context; set `RELEASED`, increment version once, and persist the verified release receipt ID/digest and finalization ID. (2) ConditionCheck the exact immutable release AuditReceipt (`VERIFIED`, release audit ID/digest, `RESERVATION_RELEASE`, release ID, old proposal/generation/owner/context and sink record/version). (3) ConditionCheck each distinct required terminal/prerequisite AuditReceipt exactly once, including the designated terminal receipt; (4+) repeat only the path-specific business-authority record checks listed for T11, using the same exact keys, states, versions and identities. Receipt keys are excluded from the business-authority list to prevent duplicates. No authority item is updated by T12-R; no item is checked twice.
  - **Path action counts:** Proposal/normal expiry: 5 (Reservation update, Proposal and ExpiryIntent checks, release and terminal receipt checks). Approval expiry: 6 (Reservation update, Proposal/Decision/ExpiryIntent checks, two receipt checks). Rejection: 5 (Reservation update, Proposal/Decision checks, two receipt checks). Grant expiry: 7 (Reservation update, Proposal/Decision/Grant/ExpiryIntent checks, two receipt checks). Grant revocation: 7 (Reservation update, Proposal/Decision/Grant/RevocationIntent checks and release/GrantRevoked receipt checks). Execution: 7 (Reservation update, Proposal/Decision/Grant/Execution checks, two receipt checks).
  - **Ordering and conditions:** T12-R runs only after T11 has created `RELEASE_AUDIT_PENDING` and its release outbox; sink delivery and independent receipt verification precede T12-R. It repeats T11's path-specific terminal authority checks so none can change between release-intent creation and finalization. T12-R is the only transition to `RELEASED`; T8N waits for that state and the exact immutable release receipt. For revocation, it confirms the exact release and GrantRevoked receipts and terminal REVOKED Grant (preserving the Section 15.11/16.7 GrantIssued receipt exclusion so compromised GrantIssued evidence cannot block revocation release); generation increments only later in T8N. Supersession uses T8E/T12-S and has no T11/T12-R release path.
  - **Lost response/crash:** Read Reservation, receipt and terminal record. If Reservation is already `RELEASED` with the same finalization ID and receipt, recover success. If it remains at the exact pending state/version, retry the same transaction. If a different generation/state is present, do not release or mutate it.
  - **Audit outage:** Keep Reservation in `RELEASE_AUDIT_PENDING`, non-authorizing and fenced. Retry only the same outbox event. Do not allow T8N or manual release.

All variants use deterministic finalization IDs and expected state versions. Lost responses are resolved by reading target records and receipts; no variant reopens a terminal state.

## 9. Crash and concurrency recovery matrix

| Race/failure | Required result |
|---|---|
| Duplicate T0, same event payload | One intake record; duplicates recover the same result. |
| T0 same key, different payload | Fail closed; preserve conflict evidence; no second lease. |
| T1 EventIdempotency/Event digest mismatch or state-version race | The Event update and EventIdempotency ConditionCheck are atomic; no Proposal, Reservation or outbox is created on mismatch. |
| T2/T4 versus Reservation replacement or expiry | The Proposal write and exact Reservation `ConditionCheck` are one transaction; changed proposal/generation/owner/context/state version rejects the intent. |
| T1X response lost | Read Proposal, Reservation, ExpiryIntent and outbox by deterministic IDs; retry only the identical pre-state transaction. |
| T1E response lost or racing T2/T4 | Recover the same expiry intent or let exactly one Proposal/Reservation version transition win; no T8E transition is eligible in expiry-pending state. |
| T3 vs T3X | One proposal/reservation-conditioned transaction wins; no grant if expiry wins. |
| T3X response lost | Read Proposal, Decision, Reservation, Grant and deterministic expiry items; accept committed state or retry only if every expected pre-version remains. |
| T3 vs T8E | One wins. If approval wins, available Grant blocks recovery. If recovery wins, old T3 fails generation/state conditions. |
| T4 rejection vs normal expiry | T4 winner remains rejection-pending; normal expiry cannot overwrite it. |
| T4 rejection vs T8E | T8E requires independent authorization and verified recovery audit; it preserves the rejection Decision. |
| T6/T7/T13 | Exactly one wins on Grant and Reservation state: consume, expire, or revoke. |
| T6/TQ | T6 checks exact ACTIVE issuer/key trust-control records; TQ updates the matching record(s). The shared-item conditions serialize; TQ-first means no T6 mutation, T6-first means CONSUMED and execution incident handling. |
| T7/TQ/T12-G | T7 and T12-G require exact ACTIVE trust-control versions; TQ updates the same record. TQ after T7 fences finalization and invokes the explicit permanent-hold outcome, not an unaudited release. |
| T8N vs T8E | Their eligibility states are disjoint: T8E requires a pending eligible Proposal/Decision and unreleased Reservation; T8N requires T12-R-finalized `RELEASED`. No direct race exists. The real rejection race is T8E vs T5: T8E winning replaces Reservation and T5 may finalize historical records; T5 winning makes T8E ineligible, after which T11/T12-R must release before T8N. |
| T8E vs T11/T12-R | No direct reservation-replacement race exists: T8E requires a pending state, while T11/T12-R require a terminal decision or execution and move Reservation through release states. In the rejection path T8E races T5; T11 cannot begin until T5 wins and the Reservation still matches the old generation. |
| T8N before T12-R or without exact release receipt | Reject. Reservation must be `RELEASED` at the expected version and the release receipt must match exact old identity, generation and event digest. |
| T8N response lost | Read Reservation/Event/EventIdempotency and deterministic Proposal/outbox. Recover `old_generation + 1`; never increment again or invent a new proposal ID. |
| T9C concurrent duplicate dispatch | Unique Dispatch record permits one logical owner. No owner reassignment after a claim or ambiguous result. |
| T9C commits but dispatch-claim audit is unavailable | Keep `DISPATCH_CLAIM_AUDIT_PENDING`; no AWS call and no replacement claim. Retry only identical audit delivery/lookup. |
| T9C audit sink accepts but acknowledgement is lost | Lookup/retry the same audit ID and byte-identical payload; verifier stores one immutable receipt; do not make an AWS call before T9CF. |
| T9CF response lost | Do not recover or replay permission. Read Execution/DispatchPermit/Dispatch/Reservation/receipt for diagnosis only. If permit remains `UNUSED`, leave claim audit-pending with no call; if consumed, T10R records `OUTCOME_UNKNOWN`. No API call is made from a repeated transaction result. |
| Worker crashes after T9C but before T9CF | Execution remains audit-pending; no external call is permitted. Continue audit recovery only. |
| Worker crashes or pauses after T9CF | Do not automatically reassign or redispatch. The worker may have received one transient permission; keep Reservation fenced and outcome `OUTCOME_UNKNOWN` until the worker is known unable to resume and evidence is reconciled. |
| AWS call timeout or stale worker pause | Keep Reservation fenced and outcome unknown; do not retry or install replacement. |
| T10 audit failure after operation | Grant remains consumed; Execution pending; retry audit only. |
| Crash after T11 before audit delivery | Reservation remains `RELEASE_AUDIT_PENDING`; retry the same outbox ID/payload. T8N is rejected. |
| Audit sink accepts T11 event but acknowledgement is lost | Resolve by the same audit ID; never create a new release event or mark Reservation `RELEASED`. |
| Receipt verified but crash before T12-R | Recover the immutable receipt and retry T12-R at the same Reservation version; T8N remains blocked. |
| T12-R response lost | Read Reservation and receipt; if exact `RELEASED` finalization exists, recover it; otherwise retry only the expected pending version. |
| Crash after T12-R before T8N | Reservation is safely released at the old generation; later T8N checks that exact receipt/version and increments once. |
| T12-G response lost | Read Grant; if expired, continue T11; never reissue grant. |
| Unresolved supersession/decision audit | Keep pending record and alert; no manual state mutation or fabricated receipt. |

## 10. Acceptance tests

### Authorization and context

- Caller cannot select/replace the production authorization provider.
- Resource/account/region are resolved by trusted components.
- Context digest binds canonical resource identity, account, region, action, exact desired configuration, trusted policy evidence, environment and execution mode.
- Decision binds verified issuer/subject and authorization-policy version.
- Caller-supplied approver identity or bucket allowlist cannot establish authority.
- Original-event digest and proposal-context digest are distinct.

### T0 and T1

- T0 has exactly three distinct Put actions (EventIdempotency, Event and intake AuditOutbox); duplicate identical intake recovers by strong reads and a conflicting digest fails.
- Concurrent same-key/same-payload T0 requests yield one intake.
- Same key with a different payload digest fails.
- Lost T0/T1 response recovers the existing lease/proposal/generation.
- T1 is atomic across Event, EventIdempotency ConditionCheck, Proposal, Reservation and outbox; a payload-digest or version mismatch creates none of the proposal-side records.
- Proposal is not executable before T1F verifies the correct receipt.

### Approval, rejection and expiry

- T1F fails on missing, invalid, mismatched or non-durable-policy receipt.
- T1F races T1X only; it does not race T8E because T8E excludes proposal-creation-audit-pending state.
- Deadline equality: approval/finalization fails at equality; expiry/takeover is eligible.
- T2/T4 conflicting concurrent decisions permit only one accepted intent.
- T2 and T4 each issue one Reservation `ConditionCheck` bound to proposal ID, generation, owner hash, context digest, expected `HELD` state and exact Reservation state version.
- T2/T4 fail atomically if the Reservation changes between request validation and transaction commit; no Proposal or Decision write may commit alone.
- Concurrent T2/T4/T1X/T3X attempts leave one authoritative Proposal transition and no orphan Decision/outbox.
- T1X/T3X use deterministic ExpiryIntent and outbox IDs, exact expected state versions, and all-or-nothing transaction writes.
- T1X/T3X lost responses recover the same intent; conflicting/mixed records fail closed and never get a new expiry ID.
- T1E races T2/T4 at expiry only; T8E is ineligible once normal expiry is pending.
- T3X contains exactly six distinct item actions, all-or-nothing; a transaction-shape test rejects duplicate item keys.
- T3X preserves the accepted approval Decision, creates no Grant, and condition-checks that the deterministic Grant item is absent.
- T3 requires verified approval and active approved TTL policy; it creates one non-consumable Grant and GrantIssued outbox.
- T3 has nine distinct actions: Proposal, Decision, Reservation, Grant, approval receipt, policy activation, GrantIssued outbox and explicit issuer/key trust-control checks; any failed condition aborts all writes.
- T3 rejects `grant_expires_at <= now_upper`, zero/negative or over-limit lifetime configuration, mismatched reservation owner/generation/context/deadline, and any stale Proposal/Decision/Reservation version.
- T3 retry recovers the same pending Grant/outbox/expiry; T3F alone makes it AVAILABLE, and only while the exact issuer and audit-key trust controls remain ACTIVE.
- T3X creates one deterministic expiry outbox and fences Reservation atomically.
- T4 accepted rejection cannot be overwritten by normal expiry/takeover.
- T5 rejection can finalize after the decision deadline if its accepted intent and audit evidence are valid.
- T5 requires exact Proposal and Decision versions and the exact immutable rejection receipt; T5/T8E concurrency has one Proposal/Decision winner and preserves the authorized subsequent handling described in §8.
- Unresolved audit receipts leave state pending and non-executable.

### T6/T7 and grant

- T6 has ten distinct actions: the original eight Grant/Proposal/Reservation/Execution/receipt/policy/outbox actions plus exact ACTIVE IssuerTrustControl and AuditKeyTrustControl ConditionChecks bound to Grant; all commit or fail atomically.
- T6 claim AuditOutbox uses a deterministic audit ID, exact canonical payload digest and `attribute_not_exists` condition; duplicate calls recover the same outbox and Execution.
- T6 updates Grant, Reservation and Execution atomically and creates exactly one Execution.
- T6 contains exactly ten distinct item actions, including both receipt checks, approved policy check and both trust-control checks; failure of any condition leaves Grant, Reservation, Execution and outbox unchanged.
- T6 requires `now < grant_expires_at`, not merely `now < decision_deadline`.
- T6 checks Proposal identity/context/generation and verified approval receipt.
- T6 transaction-shape tests enumerate exactly ten actions/ten unique keys as in Section 15.9, exclude pre-transaction reads from the action count, and reject duplicate item keys.
- Concurrent T6 calls produce one consumed Grant, one EXECUTING Reservation, one Execution and one claim outbox; lost response recovers only the same claim.
- TQ/T6 transactions share the exact issuer/key trust-control item(s). If TQ commits first, T6 commits no Grant/Reservation/Execution/outbox mutation. If T6 commits first, the Grant remains CONSUMED and the existing execution incident/uncertain-outcome process applies; it is never reset.
- T6/T7/T13 concurrency has one winner on Grant and Reservation state/version.
- TQ/T6 also serialize on exact issuer/key trust-control items; even a stored AVAILABLE Grant is non-consumable when either bound control is not ACTIVE. TQ need not wait for per-Grant T13 to block T6.
- Concurrent T6/T13, T7/T13, T6/TQ and T7/TQ tests prove exactly one applicable conditional transition wins; quarantined trust versions cannot authorize T6.
- T7 checks both approval receipts and Proposal; it increments no generation and installs no replacement.
- T7 has nine distinct actions, including approval and GrantIssued receipt checks, issuer/key trust-control checks, Proposal/Reservation fencing, ExpiryIntent and AuditOutbox; T12-G can finalize only that intent and has eight actions including the same trust-control checks.
- No grant is restored after consumption, failure or uncertainty.
- T12-G checks GrantIssued/expiry receipts and Reservation fencing; Grant expires and Proposal remains `APPROVED`.

### T8, T11, T12

- T8N requires terminal predecessor, T12-R finalized Reservation, and a separate immutable verified release receipt ConditionCheck.
- T8N rejects a wrong audit ID, payload digest, release event, old proposal, old generation, owner, context or Reservation state version.
- T8N response loss/retry recovers the same proposal and generation; no duplicate increment or second proposal is possible.
- T8N's item-action count is ten without a prior Decision and eleven with the rejection Decision check; all item keys are distinct.
- T11 and T12-R tests verify path-specific action sets/counts for normal expiry (5), approval expiry (6), rejection (5), grant expiry (7), revocation (7), and execution outcome (7), with distinct item keys and every required authority record/receipt checked.
- T8N verifies the exact release receipt before its transaction; receipt has no TTL and indefinite authorization/recovery retention. Missing, deleted, invalid, expired or inaccessible receipt blocks reacquisition.
- T11 creates one deterministic release intent and audit outbox while keeping Reservation non-authorizing but not yet `RELEASED`.
- Audit sink acknowledgement loss for T11 resolves with the same audit ID/payload; receipt-verifier restart cannot create a conflicting receipt.
- T12-R requires the exact release receipt and exact terminal authority record, and updates only the matching pending Reservation version.
- T12-R response loss, receipt-verifier crash, and crash after T12-R each recover without releasing a replacement or incrementing generation.
- T8N is rejected after T11 alone, during audit outage, and after receipt persistence but before T12-R.
- T8E requires deterministic recovery ID, authorized recovery evidence and verified audit receipt.
- T8E rejects `PROPOSAL_AUDIT_PENDING` and all proposal/approval expiry-pending states; they must complete their expiry audit and release lifecycle before normal T8N reacquisition.
- T8E/T12-S with an approval intent requires its verified intent receipt and transitions the historical Decision to the superseded audit-confirmed state exactly once.
- Rejection-preservation T12-S succeeds with either the pending rejection or the T5-finalized rejection, using the same immutable rejection-intent receipt; it never changes the replacement Reservation.
- T12-S action-shape tests cover superseded pending approval (4 actions), superseded approval intent (6), preserved rejection pending (6), and preserved finalized rejection (6).
- T8E contains eleven actions without a prior Decision or twelve with the Decision ConditionCheck; the Proposal Update and rejection-preservation ConditionCheck are mutually exclusive actions on the old Proposal key.
- T8E cannot proceed before recovery-authorization receipt verification and always emits a takeover outbox; T12-S waits for the takeover receipt and required pending-decision receipts. Creation/expiry-audit-pending proposals are not eligible for T8E.
- T8E cannot proceed with an available grant, executing operation or uncertain outcome.
- T8E preserves a pending rejection decision.
- T12-S finalizes only historical records and cannot mutate replacement Reservation.
- T11 cannot release a mismatched proposal, owner, generation or nonterminal execution.
- Release response loss and retry never release a replacement reservation.

### Grant revocation

- Each revocation trigger requires authenticated requester identity, a permitted reason category, scoped authorization and a versioned policy decision; caller-supplied strings alone fail.
- T13 uses seven distinct actions and immediately makes Grant non-consumable and Reservation fenced; duplicate identical requests recover the same revocation ID, while conflicting idempotency-key reuse fails.
- A T13 audit outage leaves REVOCATION_AUDIT_PENDING and REVOKED_HOLD, with no T13F, release, T8N or manual recovery.
- T13F requires the exact independently verified GrantRevoked receipt and exact Grant/Reservation/Proposal/Decision/revocation bindings. Approval and GrantIssued receipt references are preserved but may be untrusted and are not T13F prerequisites; lost response recovers only REVOKED/AUDIT_CONFIRMED state.
- T13/T13F never create an AuditReceipt directly; the separate verifier creates it once after sink verification.
- T13/T7 and T13/T6 races have the deterministic conditional outcomes specified in Section 16; a consumed Grant is never reset.
- Revocation of a consumed Grant produces no Grant-state mutation and enters the separate execution incident path; no event falsely claims pre-use revocation.
- A REVOKED Grant cannot become AVAILABLE; T11/T12-R revocation release must complete before T8N increments the generation.
- Clock unavailable/degraded before T13 does not block a valid authenticated emergency revocation; recorded timestamp status remains unavailable/untrusted and is never fabricated as trusted UTC.
- Clock degradation after T13 does not block T13F when the exact independent GrantRevoked receipt and state versions verify; T13F creates no trusted local timestamp or deadline comparison.
- Missing/unknown issuer or audit-key trust record prevents T3; quarantine committed before T3F prevents availability even with an otherwise valid GrantIssued receipt.
- T3/T3F racing TQ on a trust-control version has one transaction winner. TQ-first leaves the pending Grant non-consumable; T3F-first makes it AVAILABLE and requires T13 to revoke.
- For a quarantined `ISSUANCE_AUDIT_PENDING` Grant, no T7/T12-G shortcut, replacement Grant, approval reuse, reservation reacquisition or manual release occurs; reservation remains held pending a separately reviewed future release design.
- T13F succeeds with an invalid, absent or compromised-key historical approval/GrantIssued receipt reference only when the independent GrantRevoked receipt and all current identity/state bindings verify. This exception never applies to T3F or T6.
- Audit outage after T13/TQ leaves the relevant Grant or trust version fenced and non-authorizing; duplicate delivery/recovery uses the same deterministic identifiers and payload bytes.
- T6/T13 and T7/T13 races leave exactly one conditional Grant/Reservation transition committed; a lost response is recovered by strong reads and never by repeating authorization.
- Duplicate T13/TQ requests with the same authenticated identity and identical payload recover the same intent; conflicting request-ID reuse fails closed. T13F/TQF duplicate finalization never creates a second receipt or changes a terminal state.

### Dispatch and execution recovery

- No dispatch before T6F, T9F and exact single-dispatch claim.
- T9I has three distinct actions, including an atomic Dispatch-absence ConditionCheck; T9C still independently enforces unique Dispatch creation.
- T9C creates one immutable Dispatch claim and dispatch-claim AuditOutbox; it cannot itself authorize an API call.
- T9C creates one DispatchPermit in `UNUSED`; T9CF has five distinct transaction actions and atomically changes it once to `PERMIT_CONSUMED`.
- No external API call occurs until T9CF condition-checks the exact verified dispatch-claim receipt and matching Dispatch/Reservation identities.
- T9CF rejects missing, unverified, wrong-audit-ID, wrong-payload, wrong-owner, wrong-generation or wrong-context receipts.
- T9CF consumes the separate DispatchPermit `UNUSED` record into `PERMIT_CONSUMED` atomically with Execution authorization; repeat invocation cannot return a fresh permission.
- A lost/ambiguous T9CF response causes no API call and no permission replay; it moves to uncertainty handling and may sacrifice availability.
- Repeating T9CF cannot issue another permit; unknown commit outcome never causes a second application-level attempt.
- Audit outage or lost sink acknowledgement at T9C/T9CF keeps the Execution pending and never triggers an external call or replacement claim.
- Duplicate queue/Step Functions deliveries cannot create a second logical Dispatch record or change the recorded owner.
- Only the exact recorded owner with T9CF authorization may attempt the external call; automatic application/SDK/workflow retries are disabled.
- An ambiguous call or stale owner never causes automatic redispatch. The specification does not claim DynamoDB can fence an already-running worker at S3.
- An ambiguous external outcome is never automatically retried.
- `OUTCOME_UNKNOWN` is not takeover-eligible and keeps Reservation fenced.
- Reconciliation is performed only by the designated read-only role and requires recorded evidence.
- Inconclusive reconciliation remains unknown.
- A paused/stale worker may not be completely fenced at S3; Reservation stays held until the worker cannot resume and outcome is reconciled.
- Reservation release after execution requires verified terminal outcome.
- T10R/T10F bind exact Execution and Reservation versions/identities, persist outcome evidence in an outbox, and prohibit terminalization or release on ambiguous outcomes.
- T10R action-shape tests cover three actions for definitive response, three for DRY_RUN, and four for ambiguous outcome; T10F has three distinct actions.
- DRY_RUN makes no AWS write; LIVE is rejected before any S3 write.

## 11. Remaining architectural decisions

1. Identity provider, approval API, approver authorization policy, MFA and separation-of-duty rules.
2. Audit sink, signing/verification keys, immutable receipt format, retention and durability controls.
3. Trusted clock implementation, measurable maximum skew and clock-degraded behavior.
4. Single-table versus multi-table DynamoDB design and least-privilege access granularity.
5. Event deduplication retention duration and event replay threat model.
6. Approval deadline, grant TTL and service-level availability targets.
7. Which principals may invoke T8E and which states permit emergency replacement.
8. How a permanently unavailable decision/supersession audit is escalated without bypassing verification.
9. Which incident/policy triggers are mandatory versus discretionary revocations and which policy version governs those trigger mappings. Section 16 defines transaction and fail-closed semantics.
10. Whether the future AWS API supports any useful idempotency mechanism; S3 fencing and exactly-once side effects are not provided by DynamoDB.
11. How operators establish that a stale worker is unable to resume before any future resolution of `OUTCOME_UNKNOWN`.
12. Cross-Region recovery model; DynamoDB transactions do not provide cross-Region atomicity.
13. GrantIssued audit is mandatory. Section 16 defines post-T3F revocation transactions; deployment policy must still define mandatory/discretionary trigger mapping and emergency authorization thresholds.
14. Lifecycle worker scheduler, due-item discovery, retries/backoff and alert SLO.
15. IAM/table enforcement of transaction-shape constraints beyond trusted T3/T3F code.
16. External authorization boundary against paused S3 workers; no safe solution is assumed.

## 12. State and transaction consistency review

- Proposal state contains no execution lifecycle state.
- T1 binds Event and EventIdempotency payload digests and expected versions in the same transaction that creates Proposal, Reservation and proposal outbox.
- T3 binds exact Proposal, Decision, Reservation and issuer/key trust versions and computes one immutable grant expiry from the trusted decision time and bounded policy; its action count is nine.
- T6 is the sole atomic Grant-consumption/Execution-creation transaction and has exactly ten distinct item actions as detailed in Section 15.9; T6F gates readiness on claim-audit evidence.
- T3F requires exact ACTIVE issuer and audit-key trust controls in its eight-action transaction; TQ/TQF quarantine those versions and leave related issuance-pending Grants non-consumable and held.
- T13 atomically removes AVAILABLE Grant authority and fences Reservation without a local trusted-clock prerequisite; T13F requires independent GrantRevoked evidence and no clock/deadline predicate before REVOKED finalization.
- T7 fences an expired grant with nine distinct actions, including Proposal, Grant, Reservation, both approval receipts and active issuer/key trust controls. It does not change generation or install a replacement. T12-G has eight actions with the same trust-version guards.
- T2/T4 atomically condition-check exact Reservation identity, state and version with Proposal and Decision writes.
- T1X/T3X have deterministic expiry records/outboxes and atomically fence Proposal/Decision/Reservation with explicit state-version conditions.
- T8N installs a replacement only after T12-R finalization and an exact verified release receipt ConditionCheck. It increments generation exactly once; T8E is separate, authorized, audit-backed and state-limited.
- T9C creates one immutable Dispatch and one DispatchPermit but cannot invoke AWS. T9CF consumes that permit only after a verified dispatch-claim receipt. Audit outage blocks dispatch.
- T11 creates a non-authorizing release intent; T12-R alone finalizes `RELEASED`. T11 allows execution-path release only after a verified terminal Execution record and never for an uncertain execution.
- T11/T12-R use path-specific authority-record checks and action counts; T12-S finalizes recovery/rejection history without touching replacement Reservation.
- T12-G changes only Grant. T12-S changes only historical proposal/decision/recovery records. A consumed Grant is never reset by T13.
- Audit receipts are verified independently and then condition-checked as immutable records during finalization.

## 13. Concurrency and external-side-effect review

DynamoDB conditional transactions serialize competing state transitions over the same records, including approval versus expiry, grant claim versus grant expiry, T2/T4 against Reservation changes, and normal acquisition versus early recovery. Unique deterministic IDs and conditional writes prevent duplicate logical records. T8N's release receipt check, Reservation version check and generation update are in one transaction.

That does **not** provide exactly-once execution at S3. The design provides one durable logical dispatch owner, requires a verified audit receipt before dispatch authorization, and refuses automatic redispatch after an ambiguous attempt. A paused or stale worker cannot be fenced by a DynamoDB generation at the S3 API boundary; neither a ConditionCheck nor an audit receipt is atomic with the AWS call. Until the worker is conclusively unable to resume and the resource outcome is reconciled, Reservation remains fenced. This availability tradeoff is deliberate; LIVE S3 remains disabled.

## 14. Version correction matrices

### 14.1 v1.1 corrections preserved

| Required correction | Sections carried forward | Concrete change |
|---|---|---|
| T2 and T4 Reservation fencing | §§4, 5.2, 8 (T2, T4), 9, 10, 12 | Added explicit atomic Reservation `ConditionCheck` actions binding proposal ID, generation, owner hash, context digest, `HELD` state and exact state version. Added concurrency and failure tests. |
| T8N release proof and generation safety | §§2, 8 (T8N), 9, 10, 12 | Added immutable verified receipt `ConditionCheck` binding audit ID, payload digest, release event, old proposal and generation; exact Reservation state/version; deterministic response-loss recovery preventing a second increment. |
| T1X and T3X exact transaction definitions | §§4, 5.2, 8 (T1X, T3X), 9, 10, 12 | Added deterministic ExpiryIntent/audit IDs, every `Update`/`Put`/`ConditionCheck`, exact state/version expressions, atomic write sets, grant-absence check for T3X, and crash/lost-response recovery. |
| T9C dispatch-claim audit lifecycle | §§4, 5.3, 8 (T9C, new T9CF), 9, 10, 12, 13 | Made verified claim receipt mandatory before external call; added T9CF finalization and exact Dispatch/Reservation/receipt conditions; defined audit-outage and retry behavior while preserving the explicit S3 stale-worker limitation. |
| T11/T12-R complete release sequence | §§4, 5.2, 8 (T8N, T11, T12-R), 9, 10, 12 | Defined release intent, outbox delivery, immutable receipt verification and finalization; T8N requires completed T12-R plus exact receipt/version. Added recovery tests for each crash boundary. |

### 14.2 v1.2 corrections

| Finding | Sections updated | Resolution |
|---|---|---|
| T6 omitted claim AuditOutbox | §§4, 8 (T6), 9, 10, 12 | The historical six-action count is superseded. v1.5 enumerated eight actions; v1.7 added two trust-control ConditionChecks, yielding ten distinct item actions including the deterministic claim AuditOutbox Put; v1.7.1 retains this current count; see Section 15.9. |
| T3X action count incorrect | §8 (T3X), §§9–10 | T3X explicitly lists six distinct transaction actions: Proposal, Decision, Reservation, Grant ConditionCheck, ExpiryIntent Put and AuditOutbox Put. |
| T8E incomplete | §§2, 4, 8 (T8E), 9–10, 12, 13 | T8E lists canonical items, conditional paths, versions, generations, deterministic IDs, audit order, crash recovery and races. Rejection state is preserved. |
| T9CF could authorize repeated attempts | §§4–5.3, 8 (T9C/T9CF/T10), 9–10, 12–13 | T9CF consumes a one-shot permit and cannot return permission on retry. Ambiguous responses fail closed. The non-atomic S3 boundary and stale-worker residual risk remain explicit. |
| AuditReceipt immutability not enforceable | §§4, 7–8, 10–12 | Added verifier/finalizer/delivery role separation, no-TTL policy, retention/WORM requirements, key separation and the distinction between conditional writes and administrative immutability. |
| T8N release receipt retention undefined | §§4, 7–8 (T8N), 9–10, 12 | Release receipts are non-expiring authorization/recovery records; T8N strongly verifies and transactionally conditions on the exact receipt. Missing, invalid or inaccessible evidence blocks reacquisition. |

### 14.3 v1.3 review corrections

| Finding | Resolution |
|---|---|
| M1 — T3 grant issuance | Exact Proposal/Decision/Reservation state versions and identity bindings; deterministic bounded `grant_expires_at`; future-validity check; deterministic lost-response recovery. |
| M2 — T1 EventIdempotency binding | Added an atomic EventIdempotency ConditionCheck, immutable digest enforcement, exact versions, five distinct actions and retry recovery. |
| M3 — T11/T12-S/T12-R completeness | Added path-specific action lists/counts and exact Proposal, Decision, Grant, Execution, ExpiryIntent and receipt checks; supersession remains separate from reservation release. |
| M4 — T1F/T1E race descriptions | Removed impossible T8E races from proposal-creation and normal-expiry-pending states. |
| L1 — T8N/T8E race description | Marked their eligibility states as mutually exclusive and documented actual T8E/T3/T3X/T5 races plus the release ordering. |
| L2 — audit and transaction ID canonicalization | Replaced ambiguous concatenation with one versioned domain-separated, length-delimited `H` encoding; defined transaction request-token derivation and its limited role. |
| Conditional T5 review | Added exact Proposal/Decision versions, identities, receipt condition, deadline semantics, idempotency and response-loss recovery. |
| Conditional T9I review | Added an atomic Dispatch-absence ConditionCheck and exact Execution version fencing; T9C retains the definitive uniqueness guard. |
| Conditional T10R/T10F review | Specified result/ambiguity/DRY_RUN action sets, Reservation and DispatchPermit checks, authorized actors, evidence and lost-response handling. |

This v1.5 remains a documentation-only architecture proposal. It does not authorize implementation or claim production readiness. DRY_RUN remains non-mutating; LIVE S3 remains disabled.

## 15. Grant issuance, expiry, authority and recovery - normative specification

This section is normative and completes the full consolidated transaction and recovery specification. It supersedes v1.3 state/transaction text only for T2, T3, new T3F, T3X R1 handling, T6, T7, T8N/T8E Grant conditions, T11 Grant-expiry path, and T12-A/T12-G/T12-S/T12-R as stated below. Section 16 adds T13/T13F Grant revocation, TQ/TQF trust quarantine, and corresponding release/quarantine paths. All other transaction definitions, action conditions and recovery behavior remain operative. State names here are authoritative.

### 15.1 Grant lifecycle state machine

```text
Grant: ISSUANCE_AUDIT_PENDING -> AVAILABLE [T3F only, exact verified GrantIssued receipt]
Grant: AVAILABLE -> CONSUMED [T6 only]
Grant: AVAILABLE -> REVOCATION_AUDIT_PENDING [T13 only, authorized revocation intent]
Grant: REVOCATION_AUDIT_PENDING -> REVOKED [T13F only, exact verified GrantRevoked receipt]
Grant: ISSUANCE_AUDIT_PENDING | AVAILABLE -> GRANT_EXPIRY_AUDIT_PENDING [T7]
Grant: GRANT_EXPIRY_AUDIT_PENDING -> EXPIRED [T12-G]
```

T3 confirms the authenticated human decision but creates only a non-consumable pending Grant and GrantIssued outbox. T3F changes only Grant availability after valid receipts and exact ACTIVE issuer/key trust controls. TQ makes the associated trust version non-active immediately, preventing T3/T3F; pending Grants remain non-consumable and held. T6 is the sole one-use consumption transaction. T13 makes an AVAILABLE Grant non-consumable before audit delivery; T13F terminalizes revocation only after an independent receipt verifies. Neither expiry nor revocation restores availability. REVOKED and QUARANTINED trust versions are terminal. A CONSUMED Grant is never reset or changed to REVOKED; post-consumption incidents use execution incident/reconciliation procedures and do not authorize a second dispatch. Proposal/Decision remain APPROVED/APPROVAL_CONFIRMED for an issued Grant; Execution state remains authoritative only in Execution.

### 15.2 R1 - grant window expires before decision deadline

If `grant_expires_at <= now_upper` while `now_lower < decision_deadline`, T3 cannot create a future-valid Grant and T3F cannot make a pending Grant available. If T3 did not commit, Proposal and Decision remain `APPROVAL_AUDIT_PENDING`; Reservation remains `HELD`; no Grant exists. If T3 committed but T3F did not, Grant remains `ISSUANCE_AUDIT_PENDING`, Reservation remains `APPROVED_HOLD`, and it is non-consumable. This interval is intentionally fail-closed. It does not introduce an early-expiry transition, extend either deadline, or authorize execution.

A dedicated lifecycle/expiry worker role schedules T3X at `decision_deadline` and runs an idempotent due-item sweep to recover missed invocations. It uses deterministic T3X IDs and conditional versions; multiple workers need no singleton lease. Retry transaction/outbox delivery with bounded backoff and alert on age. Audit outage leaves the reservation held: after T3X, T12-A then T11 and T12-R must complete before T8N. If T3 committed, the Grant issuance/expiry audit path T7/T12-G then T11/T12-R applies after grant expiry. T8N remains blocked until exact release receipt and RELEASED state. The resource may remain reserved through the remaining decision interval and longer during audit outage. No manual release is permitted.

### 15.3 R3 - approval binds immutable TTL policy

Before human approval, the trusted approval interface displays and signs the exact policy version/digest, requested TTL, maximum lifetime, effective expiry, calculation version and clock/time-model assumptions. T2 stores these in Decision and the approval audit payload; `grant_expires_at = trusted_decision_time + min(requested_ttl, max_lifetime)`. The immutable policy version cannot be edited in place. T2, T3 and T3F condition-check the active PolicyActivation version/digest. If it changes before T3/T3F, the operation fails closed; the old intent follows T3X/T12-A/T11/T12-R and a replacement proposal requires fresh human approval. No changed policy is silently applied. T6 checks the immutable policy version/digest and exact TTL/expiry copied into Decision and Grant; policy changes do not alter an existing Grant. Once T3F has made a Grant AVAILABLE, any applicable revocation trigger follows Section 16; the policy determines which triggers mandate revocation, but cannot weaken the Section 16 fail-closed transaction behavior.

### 15.4 T2 - approval-intent transaction (5 actions)

Exact distinct items/actions: (1) Update Proposal from PENDING_APPROVAL to APPROVAL_AUDIT_PENDING with exact version, proposal, context, generation and `now_upper < decision_deadline`; (2) ConditionCheck Reservation HELD at exact version/proposal/generation/owner/context/deadline; (3) Put authenticated Decision with identity, decision time, policy version/digest, TTL inputs/effective expiry, time model and idempotency key; (4) Put immutable approval AuditOutbox; (5) ConditionCheck immutable active PolicyActivation/GrantTTLPolicy. All-or-nothing. Same-key/same-payload retry recovers same intent; conflicting key reuse fails. Policy mismatch means no Decision; approver must review a new challenge. T2/T4/expiry race on Proposal/Reservation versions.

### 15.5 T3 - approval confirmation and Grant creation (9 actions)

T3 requires authenticated approval, exact verified approval receipt, exact Proposal/Decision/Reservation versions and identities, `now_upper < decision_deadline`, future-valid fixed grant expiry and active approved policy version/digest. It copies the TTL values from Decision and does not recalculate under changed policy.

Nine distinct transaction actions: (1) Update Proposal to APPROVED; (2) Update Decision to APPROVAL_CONFIRMED; (3) Update Reservation HELD->APPROVED_HOLD and bind exact grant expiry; (4) Put deterministic Grant `ISSUANCE_AUDIT_PENDING`, recording the exact issuer principal/version and GrantIssued signing key ID/version; (5) ConditionCheck exact verified approval receipt; (6) ConditionCheck active policy version/digest; (7) Put deterministic GrantIssued AuditOutbox; (8) ConditionCheck IssuerTrustControl for this exact principal/version, requiring explicit ACTIVE and exact expected version; (9) ConditionCheck AuditKeyTrustControl for this exact key ID/version, requiring explicit ACTIVE and exact expected version. The two trust-control records are distinct from one another and every other item key. Conditions bind proposal/decision/grant IDs, context, resource/action, owner/generation, approval subject, policy version/digest, expiry, issuer and key versions. All nine commit or none. Trust-control absence or any status other than ACTIVE fails closed. Lost response reads all items and returns only the exact pending Grant/outbox; retry only against original versions with absent deterministic keys. Never extend expiry or issue another Grant.

### 15.6 GrantIssued event and verifier

The canonical versioned GrantIssued payload binds Grant, Proposal and Decision IDs; approval receipt ID/digest; canonical resource/account/region/action/context digest; Reservation ID/owner/generation; policy version/digest; requested, maximum and effective TTL; exact `grant_expires_at`; trusted decision/issuance times and time-model version; runtime issuer principal/session and deployment identity; and payload digest. Its event means a durable Grant record was created, not that it can execute. `audit_id` and operation IDs use Section 7's versioned domain-separated length-delimited H encoding. Retries deliver identical ID and bytes.

The independent verifier authenticates sink evidence and validates exact event ID/digest, Grant/Decision, resource/action/context, Reservation generation, policy/TTL/expiry, issuer identity, sink integrity and receipt authenticity. It rejects another Grant, decision, context, generation, policy or issuer. Only verifier creates immutable AuditReceipt. T3F independently validates and transactionally checks exact receipt key, ID, digest, VERIFIED status and sink record/version.

### 15.7 T3F - Grant availability finalization (8 actions)

Only a dedicated finalizer may invoke T3F; it cannot create Grants or receipts. Eight distinct actions: (1) Update Grant ISSUANCE_AUDIT_PENDING->AVAILABLE with exact state version and all approval/context/resource/action/generation/policy/TTL/expiry/issuer/key bindings, receipt ID/digest, and `now_upper < grant_expires_at`; (2) ConditionCheck Proposal APPROVED exact version/grant/context/generation; (3) ConditionCheck Decision APPROVAL_CONFIRMED exact subject/policy/TTL/expiry; (4) ConditionCheck Reservation APPROVED_HOLD exact version/owner/generation/context/grant/expiry; (5) ConditionCheck active immutable policy version/digest; (6) ConditionCheck exact verified GrantIssued receipt and sink record/version; (7) ConditionCheck exact IssuerTrustControl for the Grant's issuer principal/version, explicit ACTIVE at the expected version; (8) ConditionCheck exact AuditKeyTrustControl for the GrantIssued key ID/version, explicit ACTIVE at the expected version. No repeated item keys; the trust-control records are distinct transaction participants.

Deterministic operation ID binds receipt and all pre-state versions, including both trust-control versions. Lost response returns success only for the identical AVAILABLE Grant/receipt. Retry only from exact pending versions and still-ACTIVE trust-control records. T3F/T7 race on Grant and Reservation; complementary time conditions and state versions give one winner. T7/T13 also race on Grant and Reservation; one non-consumable expiry or revocation pending path wins. TQ races T3F on both exact trust-control item(s): if quarantine commits first, T3F fails; if T3F commits first, the Grant is AVAILABLE and the ordinary T13 revocation lifecycle is required. Missing/substituted receipt, policy mismatch, expiry, audit outage or trust quarantine leaves Grant non-consumable.

### 15.8 R1 - T3X and lifecycle recovery

T3X remains its v1.3 six-action transition and is eligible only at `now_lower >= decision_deadline`; it does not transition at grant expiry. T3X atomically updates Proposal, Decision and Reservation, checks deterministic Grant absence, and writes ExpiryIntent/outbox. The lifecycle worker is stateless/idempotent; due-item scheduling and sweep may invoke it repeatedly. Lost responses recover via deterministic IDs; audit delivery uses same ID/payload. T12-A verifies approval-intent and expiry receipts and Grant absence; T11 creates release intent; T12-R alone releases; T8N checks exact release receipt and increments generation once. Audit outage means no terminalization, release or reacquisition.

### 15.9 T6 - atomic one-use consumption (10 actions)

v1.7.1 retains v1.7's supersession of the eight-action v1.5/v1.6 T6 count. The ten distinct actions are the eight previously listed—(1) Update Grant AVAILABLE->CONSUMED; (2) ConditionCheck Proposal APPROVED; (3) Update Reservation APPROVED_HOLD->EXECUTING; (4) Put unique Execution; (5) ConditionCheck approval receipt; (6) ConditionCheck GrantIssued receipt; (7) ConditionCheck immutable approved TTL policy/version; (8) Put claim AuditOutbox—plus (9) ConditionCheck exact IssuerTrustControl ACTIVE at the version and principal recorded in Grant; and (10) ConditionCheck exact AuditKeyTrustControl ACTIVE at the key ID/version recorded in Grant. Grant condition binds exact Grant/Decision/Proposal/resource/action/context/approver/generation/owner/policy/TTL/expiry/issuer/key and receipt refs. Require `now_upper < grant_expires_at`. ISSUANCE_AUDIT_PENDING, REVOCATION_AUDIT_PENDING, REVOKED, quarantined trust, missing/substituted receipt, expired, consumed or unknown Grant fails before claim. All ten actions commit atomically; T6 does not call S3. Lost response recovers same Execution only; never reopens Grant.

### 15.10 T7 - Grant expiry (9 actions)

T7 handles Grant `ISSUANCE_AUDIT_PENDING` or `AVAILABLE` at exact `now_lower >= grant_expires_at`.

| # | Action | Logical item key | Condition / write |
|---|---|---|---|
| 1 | Update Grant | `GRANT#<grant_id>` | Require exact state/version, `ISSUANCE_AUDIT_PENDING` or `AVAILABLE`, context, proposal/decision/resource/action, issuer/key, generation, owner, policy, TTL and expiry bindings. Set `GRANT_EXPIRY_AUDIT_PENDING`; increment version. |
| 2 | ConditionCheck Proposal | `PROPOSAL#<proposal_id>` | Exact `APPROVED`, proposal/version/context/generation/decision bindings. |
| 3 | Update Reservation | `RESERVATION#<canonical_resource_key>` | Exact `APPROVED_HOLD`, version, proposal/grant/owner/generation/context/expiry. Set `GRANT_EXPIRY_AUDIT_PENDING`; increment version. |
| 4 | ConditionCheck approval receipt | `AUDIT_RECEIPT#<approval_audit_id>` | Exact VERIFIED approval receipt and payload/sink bindings. |
| 5 | ConditionCheck GrantIssued receipt | `AUDIT_RECEIPT#<grant_issued_audit_id>` | Exact VERIFIED GrantIssued receipt and payload/sink bindings. |
| 6 | Put ExpiryIntent | `EXPIRY#<expiry_id>` | `attribute_not_exists(PK)`; deterministic ID and exact Grant/Proposal/Decision/Reservation versions, expiry and payload digest. |
| 7 | Put expiry AuditOutbox | `AUDIT#<expiry_audit_id>` | `attribute_not_exists(PK)`; immutable deterministic expiry event bytes/digest. |
| 8 | ConditionCheck IssuerTrustControl | `TRUST#ISSUER#<canonical_principal_id>#<issuer_version>` | Exact Grant-bound issuer version explicitly `ACTIVE` at expected state version. |
| 9 | ConditionCheck AuditKeyTrustControl | `TRUST#AUDIT_KEY#<key_id>#<key_version>` | Exact GrantIssued key version explicitly `ACTIVE` at expected state version. |

These nine logical item keys are distinct and must map to nine distinct physical keys in the selected DynamoDB schema. Every action commits or none. If either trust version is quarantined or evidence cannot be verified, the transition fails closed. For a Grant still `ISSUANCE_AUDIT_PENDING`, the TQ-before-T7 path therefore remains held. For an already AVAILABLE Grant, a trust quarantine blocks T7 and T6; T13 must establish the revocation fence before the revocation release lifecycle. If T7 commits first and TQ later quarantines a bound trust version, R13's permanent-hold rule in Section 16.8 applies; no compromised receipt is accepted to release it. If audit evidence is unavailable, no release occurs. T3F/T7 complementary time conditions and versions serialize. No generation change or replacement.

### 15.11 T8N/T8E, T11 and finalizer ordering

T8N retains 10 actions without a Decision and 11 with a decision-bearing path; T8E retains 11/12. T8N accepts grant expiry only after T12-G and exact release proof, or Grant revocation only after T13F and the revocation T11/T12-R path with exact release proof. It rejects ISSUANCE_AUDIT_PENDING, AVAILABLE, REVOCATION_AUDIT_PENDING, GRANT_EXPIRY_AUDIT_PENDING or unknown Grant. T8E requires Grant and Execution absent; any Grant blocks early takeover. T11 grant-expiry branch remains 7 actions and requires Grant EXPIRED after T12-G, binding issuance and expiry evidence; its revocation branch has seven actions and requires Grant REVOKED after T13F. T12-R grant-expiry remains 7 actions and its revocation branch has seven; it is the only transition to RELEASED. T8N then consumes exact release proof and increments generation once. T12-A remains 6 actions and only applies after T3X; T12-S retains 4/6/6/6 paths and cannot supersede a proposal once a Grant exists.

**Receipt-exception scope for release and reacquisition:** The `T8N` revocation branch's existing terminal-receipt ConditionCheck is specifically `AUDIT_RECEIPT#<grant_revoked_audit_id>` with exact VERIFIED status, revocation ID, payload digest, Grant/Proposal/Decision/resource/context/generation bindings and sink version. It does not require the approval or GrantIssued receipt when those are marked untrusted due to issuer/key compromise. T8N still requires its exact reservation-release receipt, `Grant = REVOKED`, `RevocationIntent = AUDIT_CONFIRMED`, terminal Proposal/Decision identities and versions, and the expected Event/EventIdempotency sequence. The grant-expiry branch is different: it requires the normal GrantIssued/expiry evidence through T12-G and its release proof. This exception is confined to the revocation path; no receipt requirement is dropped for T3F, T6 or ordinary expiry.

In the revocation path, T11 and T12-R each remain seven actions. T11 requires the exact `REVOKED_HOLD` Reservation, APPROVED Proposal and APPROVAL_CONFIRMED Decision records, Grant `REVOKED`, audit-confirmed RevocationIntent, verified GrantRevoked receipt, and creates the deterministic release outbox. T12-R requires the exact release receipt and GrantRevoked receipt and transitions only that Reservation to `RELEASED`. Neither transaction checks or trusts the compromised GrantIssued receipt. Its reference remains in historical records as `UNTRUSTED`; this does not weaken business-state or identity/version checks. T8N runs only after these conditions.

### 15.12 T12-G exact finalization (8 actions)

| # | Action | Logical item key | Condition / write |
|---|---|---|---|
| 1 | Update Grant | `GRANT#<grant_id>` | Exact `GRANT_EXPIRY_AUDIT_PENDING`, version, Grant/Proposal/Decision/resource/action/context/generation/owner/policy/expiry bindings. Set `EXPIRED`; increment version. |
| 2 | Update ExpiryIntent | `EXPIRY#<expiry_id>` | Exact `PENDING`, version and expiry payload digest. Set `AUDIT_CONFIRMED`; bind receipt. |
| 3 | ConditionCheck GrantIssued receipt | `AUDIT_RECEIPT#<grant_issued_audit_id>` | Exact VERIFIED GrantIssued event/receipt, digest and sink version. |
| 4 | ConditionCheck expiry receipt | `AUDIT_RECEIPT#<expiry_audit_id>` | Exact VERIFIED Grant-expiry event, expiry ID, digest and sink version. |
| 5 | ConditionCheck Proposal | `PROPOSAL#<proposal_id>` | Exact `APPROVED`, version/context/generation/decision. |
| 6 | ConditionCheck Reservation | `RESERVATION#<canonical_resource_key>` | Exact `GRANT_EXPIRY_AUDIT_PENDING`, version/proposal/grant/owner/generation/context/expiry. |
| 7 | ConditionCheck IssuerTrustControl | `TRUST#ISSUER#<canonical_principal_id>#<issuer_version>` | Exact Grant-bound version remains explicitly `ACTIVE`. |
| 8 | ConditionCheck AuditKeyTrustControl | `TRUST#AUDIT_KEY#<key_id>#<key_version>` | Exact GrantIssued key version remains explicitly `ACTIVE`. |

These eight logical item keys are distinct and must map to eight distinct physical keys in the selected DynamoDB schema. Require `now_lower >= grant_expires_at`; if either trust version is quarantined, T12-G fails atomically and does not change Grant, ExpiryIntent or Reservation. It does not accept an alternate receipt or the revocation exception. Grant never becomes AVAILABLE. Lost response recovers only identical IDs/versions/receipts. Any subsequent compromise of the receipts used for ordinary expiry blocks ordinary T11/T12-R release; see Section 16.8.

### 15.13 Recovery matrix and acceptance criteria

| Failure | Required result |
|---|---|
| T3 committed, outbox not sent | Grant pending; retry same event; no T6. |
| Sink accepted, acknowledgement lost | Lookup same ID/bytes; one receipt. |
| Receipt exists, verifier unavailable | T3F/T7 wait; no availability/consumption. |
| Receipt verified, T3F response lost | Read versions; return same AVAILABLE state only. |
| Grant expires during issuance | T3F fails; T7 requires expiry and receipts; hold through T12-G/T11/T12-R. |
| Reservation/policy changes | T3F fails; Grant presence blocks T8E. |
| Duplicate T3F/T6 | Conditions allow one finalize/consume; no new authority on retry. |
| Audit/lifecycle outage | Pending remains fenced; deterministic retry; hold may persist; no manual mutation. |
| TTL policy changes before T3/T3F | Active-policy check fails; old intent expires; new approval required. |

Tests must cover wrong Grant/Decision/resource/action/context/generation/policy/expiry/issuer receipt substitution; T3F/T7/T6 and TQ/T3F races; lost responses; duplicate keys/action limits; role denial; and R1 held interval/recovery. R11 adds: (a) T13 accepted with clock unavailable before commit when trusted authz is valid and request time is labeled unavailable; (b) T13F completes when clock degrades after T13; (c) issuer/key quarantine before T3F blocks activation and T3F/quarantine races serialize; (d) T13F succeeds without trusting compromised historical approval/GrantIssued evidence only with an independently verified GrantRevoked receipt; (e) audit outage during T13/TQ leaves the immediate fence in place and blocks finalization/release; (f) T6/T13 and T7/T13 each produce exactly one conditional winner; and (g) lost responses and duplicate T13/T13F/TQ/TQF recovery return only the original IDs/payloads/states. Regression tests also prove degraded clocks do not alter T6/T7 deadline equality rules (`now_upper < grant_expires_at` for claim; `now_lower >= grant_expires_at` for expiry). All transactions remain under AWS limits; counts and distinct keys are registered below.

### 15.14 Action-count register and R1-R17 traceability

| Transactions | Actions |
|---|---|
| T0/T1/T1F/T1X/T1E | 3/5/4/4/5 |
| T2/T3/T3F/T3X | 5/9/8/6 |
| T4/T5/T6/T6F/T7 | 4/3/10/4/9 |
| T8N/T8E | 10/11; 11/12 |
| T9I/T9F/T9C/T9CF | 3/3/5/5 |
| T10R definitive/DRY_RUN/ambiguous; T10F | 3/3/4; 3 |
| T11 normal/approval-expiry/rejection/grant-expiry/revocation/execution | 5/6/5/7/7/7 |
| T12-P/T12-A/T12-G | 4/6/8 |
| T12-S pending approval/approval pending/rejection pending/rejection final | 4/6/6/6 |
| T12-R normal/approval-expiry/rejection/grant-expiry/revocation/execution | 5/6/5/7/7/7 |
| T13/T13F revocation intent/finalization | 7/7 |
| TQ/TQF issuer or audit-key quarantine/finalization | 4/3 per trust-control item |

| Review | v1.4 resolution |
|---|---|
| R1 | Sections 15.2, 15.8, 15.13: pending/held interval, lifecycle worker, audit outage and release sequence; no early expiry. |
| R2 | Sections 15.1, 15.5-15.7, 15.9-15.12: separate event, independent receipt, T3F gate and consumption/expiry binding. |
| R3 | Sections 15.3-15.7, 15.9: TTL policy and effective expiry bound to decision; mismatch fails closed. |
| R4 | Sections 1, 5.3, 13 and 15.13: no S3 fencing claim; LIVE disabled pending external evidence. |
| R5 | Sections 7.2, 15.6-15.7, 15.15: distinct principals and explicit trust/permission limits. |
| R6 (historical v1.5) | Sections 2, 15.9, 15.14 and 18: v1.5's eight-action count is retained as historical; v1.7 introduced the ten-key current design, and v1.7.1 retains that supersession, reads excluded. |
| R7 | Sections 5.2, 15.1, 15.3, 16 and 18: AVAILABLE-only revocation, immediate non-consumable fence, verified audit finalization, release ordering and consumed-grant handling. |
| R8 | Sections 6, 16.3-16.7, 17.1: T13 emergency authorization and timestamp-quality handling do not depend on healthy local clock; T13F has no deadline predicate. Other time checks remain strict. |
| R9 | Sections 4, 5.2, 15.5-15.7, 16.8 and 18: TQ/TQF quarantine issuer/key versions; T3/T3F require exact active trust records. Existing pending grants remain non-consumable and held indefinitely after quarantine. |
| R10 | Sections 16.3-16.5 and 16.8: compromised approval/GrantIssued evidence is preserved as historical reference but is not a T13/T13F condition; GrantRevoked is verified under independent trust. |
| R11 | Sections 15.13, 16.7-16.8 and 18: explicit adversarial, race, outage and recovery tests. |
| R12 | Sections 8/T6, 15.9, 16.6, 16.8 and 18: T6's two trust-control ConditionChecks share keys with TQ and make TQ/T6 atomic winners. |
| R13 | Sections 15.10, 15.12 and 16.8: T7/TQ/T12-G outcomes are defined; compromised-receipt ordinary expiry retains a permanent Reservation hold. |
| R14 | Sections 15.10, 15.12, 15.14 and 18: T7=9, T12-G=8, with every unique key enumerated. |
| R15 | Sections 15.11, 16.3-16.7, 18: receipt exception applies only to revocation and its release/reacquisition; ordinary expiry/T3F/T6 remain gated. |
| R16 | Sections 15.13 and 16.7-16.8: T13F success/failure, clock, outage, response-loss, duplicates and T3F/T6 controls are explicit. |
| R17 | Metadata and Section 20 identify v1.7.1 as current; v1.0-v1.7 remain historical. |

Unresolved deployment decisions: IdP/MFA and separation-of-duty policy; sink/WORM/key custody and independent emergency audit trust domain; trusted clock bounds; active policy/trust registry store and provisioning; lifecycle scheduler/SLO; DynamoDB table/IAM enforcement; revocation-trigger mapping and emergency authorization thresholds; and incident SLO/escalation for permanently held quarantined proposals. DynamoDB IAM does not validate transaction expressions, so T3/T3F/T13/TQ code remains trusted computing base and generic transaction proxies are forbidden. If role/key/table boundaries cannot be enforced, implementation is blocked pending a safer design.

### 15.15 Service principals, permissions and trust boundaries

| Principal | Permitted operation | Required denial |
|---|---|---|
| Human approver | Submit authenticated approval/rejection for the exact proposal and displayed TTL terms | No DynamoDB lifecycle writes; cannot issue, finalize or consume a Grant |
| Approval-facing service | Verify IdP identity, authorization policy and signed assertion; invoke T2/T4 | No Grant or AuditReceipt writes; no approval finalization |
| Grant issuer | Invoke only T3 and create `ISSUANCE_AUDIT_PENDING` Grant plus outbox | No receipt creation, Grant availability, T6 or generic state write |
| Grant finalizer | Invoke only T3F after independent receipt verification | No Grant creation, receipt creation/replacement, Decision mutation or consumption |
| Outbox dispatcher | Deliver/lookup the same immutable audit ID and payload | No AuditReceipt or lifecycle writes |
| Receipt verifier | Validate sink evidence and create one immutable AuditReceipt | No Grant, Decision, Reservation or outbox mutation |
| Lifecycle/expiry worker | Invoke T1X/T1E/T3X/T7/T11 and deterministic retries | No human approval, grant issuance/availability, fabricated receipt, manual release or uncertain-operation takeover |
| Revocation service/finalizer | Authenticated security/policy principal invokes T13; separate finalizer invokes T13F after independent receipt verification | No role may self-approve through human identity, forge receipt, reset CONSUMED Grant, or release Reservation outside T11/T12-R |
| Trust-quarantine service/finalizer | Independent security principal invokes TQ; separate finalizer invokes TQF after independent receipt verification | Affected issuer/key administrator, ordinary approver/issuer, receipt dispatcher; cannot restore quarantined trust versions |
| Orchestrator/remediation executor | Invoke T6 and subsequent approved execution transitions | No caller-supplied authority, approval bypass, Grant issue/finalization or LIVE execution |

Human identity must derive from authenticated IdP evidence; service identity/issuer from trusted runtime credentials and deployment attestation, never request fields. Separate role trust policies, scoped resources/keys, explicit denies for direct `PutItem`/`UpdateItem`/`DeleteItem`/batch writes and separate entry points are required. Human/API/orchestrator principals receive no transaction authority on approval/grant records. Role names alone do not establish separation. DynamoDB IAM does not validate transaction expressions; T3/T3F code is trusted computing base. Do not expose a generic transaction proxy. Where resource/attribute scoping cannot enforce the boundary, use separately controlled tables/services or block implementation pending a reviewed design.

### 15.16 LIVE gate

LIVE S3 remains disabled. Reconsideration requires a separately reviewed external authorization boundary preventing a paused/stale worker from issuing S3 mutations after authorization ceases, and adversarial evidence for retry suppression, ambiguous outcomes, deployed IAM/network/runtime controls and stale-worker behavior. DynamoDB cannot fence at S3 or guarantee exactly-once execution. This proposal does not authorize implementation or claim production readiness.

## 16. Post-availability Grant revocation

This section defines the revocation lifecycle for a Grant that has reached AVAILABLE. It supplements the T0-T12 baseline with T13 and T13F. Revocation is a security action separate from human approval, Grant issuance, expiration, execution outcome, and reservation release. It does not amend or erase the approval record. A Grant that was consumed cannot be reset or retroactively treated as unused.

### 16.1 Revocation triggers and authority

A qualifying trigger is converted into a canonical, authenticated revocation request. Trigger categories are:

| Trigger | Required request evidence |
|---|---|
| Security incident | Incident ID, severity, affected principal/resource, containment authority |
| Fraudulent or invalid approval discovered after issuance | Evidence reference, affected Decision/approver, investigator identity |
| Policy change | New policy version/digest, affected scope, policy owner authorization |
| Resource compromise | Resource identity, incident reference and containment classification |
| Administrative cancellation | Authenticated administrative principal, reason code and approval under change policy |
| Grant issuer or audit-key compromise | Key/issuer identifier, compromise window, incident authority and affected Grant set |
| Explicit operational cancellation | Authenticated service owner or security operator, reason code and change/incident reference |

The revocation service authenticates the requesting principal from trusted identity/session evidence and evaluates a versioned revocation policy. A caller-supplied identity, reason string, event field, or incident number alone is not authorization. Human approvers may submit a revocation request, but cannot execute T13, issue a Grant, finalize revocation, create a receipt, or release a Reservation. The Grant issuer and approval-facing service may not revoke Grants they issued or approved. Routine revocation requires an authorized security/policy principal distinct from the approver and issuer.

An emergency security incident principal may invoke T13 to fence a Grant without waiting for a second human approval when delay would preserve authorization. Its role is narrowly scoped to T13 and only to the affected account/resource or incident scope. A separate finalizer runs T13F. Emergency use requires strong authentication, incident reference, immutable audit, immediate alert, and post-incident independent review. Authentication and authorization must be established through the trusted service/IAM identity path and an independently controlled emergency policy, not a local timestamp or caller-supplied identity; if that identity path is unavailable or ambiguous, deny. No emergency role may bypass receipt verification, T13F, T11, or T12-R. Break-glass identity and policy changes are independently logged.

### 16.2 Revocation states and invariants

Grant transitions:

- AVAILABLE -> REVOCATION_AUDIT_PENDING by T13.
- REVOCATION_AUDIT_PENDING -> REVOKED by T13F only, after exact GrantRevoked receipt verification.
- REVOKED is terminal and is never changed to AVAILABLE.
- CONSUMED is not changed by revocation. It remains bound to its one Execution.
- ISSUANCE_AUDIT_PENDING is not an available Grant; issuance/expiry handling remains T3F/T7. T13 does not finalize or supersede that lifecycle.
- GRANT_EXPIRY_AUDIT_PENDING and EXPIRED are not eligible for T13. T7/T12-G has priority once it has fenced the Grant.

Reservation transitions:

- APPROVED_HOLD -> REVOCATION_AUDIT_PENDING atomically in T13.
- REVOCATION_AUDIT_PENDING -> REVOKED_HOLD atomically in T13F.
- REVOKED_HOLD -> RELEASE_AUDIT_PENDING only through the new revocation branch of T11.
- RELEASE_AUDIT_PENDING -> RELEASED only through the revocation branch of T12-R.
- T8N may create a replacement only after exact T12-R finalization and release receipt; it increments generation once.
- T8E cannot replace a reservation while any Grant record exists.

The Proposal remains APPROVED and Decision remains APPROVAL_CONFIRMED: they describe the accepted historical decision. Grant and Reservation are authoritative for current consumption and resource-fence status. No proposal or decision transition can restore Grant authority.

### 16.3 T13 - authorized revocation intent and immediate fence (7 actions; no trusted-clock prerequisite)

Deterministic identifiers:

- revocation_id = H("iam03b-grant-revocation-v1", grant_id, request_id, grant_state_version, generation, context_digest, reason_code)
- grant_revoked_audit_id = H("iam03b-audit-v1", "GrantRevoked", grant_id, decimal(new_grant_state_version), payload_digest), using the canonical field framing in Section 7.
- transaction operation ID follows the Section 7 transaction hash rule over T13, revocation_id, immutable payload digest and expected versions.

The request_id is an idempotency identifier, not authority. The revocation service scopes it to authenticated principal, Grant, reason code and incident/policy reference. Repeating the same key and identical request returns the same revocation intent. Reusing it with conflicting data fails closed. A new request cannot overwrite an existing T13 intent for the same Grant.

One TransactWriteItems request performs these seven actions on distinct keys:

| # | Action | Logical item key | Condition and write |
|---|---|---|---|
| 1 | Update Grant | GRANT#<grant_id> | Require AVAILABLE, exact state version, proposal/decision IDs, context digest, generation, owner hash, policy version/digest and grant_expires_at. Set REVOCATION_AUDIT_PENDING, revocation_id, request ID, reason code, requester reference and increment version. This state is non-consumable immediately upon T13 commit. |
| 2 | Update Reservation | RESERVATION#<resource_key> | Require APPROVED_HOLD, exact version, Grant/proposal ID, owner hash, generation, context digest and grant expiry. Set REVOCATION_AUDIT_PENDING, bind revocation_id and increment version. |
| 3 | ConditionCheck Proposal | PROPOSAL#<proposal_id> | Require APPROVED, exact state version, proposal/decision IDs, context digest and generation. |
| 4 | ConditionCheck Decision | DECISION#<decision_id> | Require APPROVAL_CONFIRMED, exact state version, authenticated subject reference, proposal/generation/context, policy and TTL/expiry bindings. |
| 5 | ConditionCheck active RevocationPolicy | REVOCATION_POLICY#<policy_version> | Require the exact active immutable policy version/digest, authorized trigger category, requester role class, scope and emergency-use rules evaluated by the trusted entrypoint. |
| 6 | Put RevocationIntent | REVOCATION#<revocation_id> | Require attribute_not_exists(PK); store authenticated requester and authorization evidence reference, reason/incident data, old versions, immutable context, original approval/GrantIssued receipt references as untrusted historical references, deterministic event ID and payload digest, `request_time_status`, source/health/uncertainty, optional explicitly untrusted UTC observation, optional runtime-scoped monotonic diagnostic, state PENDING and state version 1. No local timestamp is labeled trusted when clock health is degraded or unavailable. |
| 7 | Put GrantRevoked AuditOutbox | AUDIT#<grant_revoked_audit_id> | Require attribute_not_exists(PK); store canonical immutable GrantRevoked payload and digest. The event records that T13 has removed consumption authority and that audit finalization remains pending; it does not claim the final REVOKED state has been audit-confirmed. |

All item keys must be distinct. T13 uses seven actions, below the current DynamoDB limit of 100 actions and 4 MB, and may only target one AWS account and Region. No key can be targeted by more than one action. The authenticated assertion and effective authorization decision are verified by the trusted T13 service before the transaction; the immutable RevocationIntent records the verified evidence and the transaction condition-checks the exact policy version. T13 deliberately does not require approval or GrantIssued receipts to be trusted: revocation must remain possible when issuer or audit-key compromise is the trigger, and revocation only removes authority. The existing Grant/Proposal/Decision identities and versions are checked instead. These rules are subject to the cited DynamoDB transaction constraints.

### 16.4 GrantRevoked event and receipt verification

The versioned GrantRevoked event binds at minimum:

- Event schema/version, audit ID, revocation ID and canonical payload digest.
- Grant, Proposal and Decision IDs and their expected state versions.
- Grant state before/after T13 and the fact it is non-consumable from the T13 commit.
- Canonical resource identity, AWS partition/account/region, action and immutable context digest.
- Reservation identity, old owner hash, generation and state version.
- Historical approval and GrantIssued audit IDs/digests and any recorded sink versions, labeled as historical references whose trust may be under investigation; the event does not rely on their verification when the trigger is issuer/audit-key compromise.
- Revocation reason code, incident/policy/change reference and authenticated requester principal/session.
- Revocation authorization-policy version and time-quality record: clock source, health, uncertainty, observation status, nullable UTC observation, runtime ID and optional runtime-scoped monotonic diagnostic, plus time-model version. A degraded local observation is expressly untrusted and is not used as a transaction deadline or represented as trusted time. The authenticated request's signed issuer timestamp, if present, is preserved separately with issuer provenance.
- Issuer/deployment identity, transaction operation ID and expected post-state versions.

The outbox dispatcher delivers only the immutable event bytes using the same deterministic audit ID through an audit trust domain independent of the issuer or key under investigation. On acknowledgement loss, it looks up that same ID and compares exact payload digest and sink version. A different payload for the ID is an integrity incident. The independent receipt verifier retrieves the authoritative sink record, verifies authenticity/signature or authorized lookup, digest, all bindings, sink identity/version and retention state, then conditionally creates one immutable VERIFIED AuditReceipt. Its verification keys, administrative path and evidence retention cannot depend on the compromised issuer/key. A Boolean confirmation or T13 transaction response is not receipt evidence. The verifier cannot mutate Grant, Reservation, RevocationIntent or lifecycle state.

### 16.5 T13F - audit-gated revocation finalization (7 actions; clock-health independent)

T13F is callable only by a distinct revocation finalizer after independent receipt verification. It verifies the sink evidence before constructing a transaction and then rechecks the exact immutable receipt and source records transactionally. It has no deadline condition and does not require healthy local clock status: after T13 commits, clock degradation cannot strand an otherwise valid audit finalization. T13F does not create or persist a local timestamp; the independently verified sink acceptance time remains separately sourced evidence. Clock-health metrics may be recorded as non-authoritative operational telemetry only. It does not weaken T6/T7 or any other deadline-dependent operation.

| # | Action | Logical item key | Condition and write |
|---|---|---|---|
| 1 | Update Grant | GRANT#<grant_id> | Require REVOCATION_AUDIT_PENDING at exact version, revocation_id, request ID, context/generation/owner and GrantRevoked receipt ID/digest. Set REVOKED and increment version. |
| 2 | Update Reservation | RESERVATION#<resource_key> | Require REVOCATION_AUDIT_PENDING at exact version and same grant/proposal/owner/generation/context/revocation_id. Set REVOKED_HOLD, store receipt reference and increment version. |
| 3 | Update RevocationIntent | REVOCATION#<revocation_id> | Require PENDING at exact version and payload digest. Set AUDIT_CONFIRMED, store receipt ID/digest and increment version. |
| 4 | ConditionCheck Proposal | PROPOSAL#<proposal_id> | Exact APPROVED state/version/context/generation; this historical approval is not rewritten. |
| 5 | ConditionCheck Decision | DECISION#<decision_id> | Exact APPROVAL_CONFIRMED state/version/subject/policy/TTL/expiry/context/generation. |
| 6 | ConditionCheck RevocationPolicy | REVOCATION_POLICY#<policy_version> | Exact immutable policy version/digest recorded in RevocationIntent; it need not remain the active policy. |
| 7 | ConditionCheck GrantRevoked receipt | AUDIT_RECEIPT#<grant_revoked_audit_id> | Exact VERIFIED GrantRevoked event, revocation ID, payload digest, all bindings and sink version. |

T13F uses seven unique item keys and does not create another Grant or outbox. It deliberately does not condition on the historical approval or GrantIssued receipts: requiring them would make emergency revocation impossible when the issuer or the key that authenticated those records is compromised. T13 instead conditions on the immutable Grant, Proposal, Decision, Reservation and authorized revocation intent identities/versions; those records establish which authority is being removed, not that the compromised approval evidence is trustworthy. Their original receipt IDs/digests and sink references remain preserved and explicitly marked untrusted pending investigation. The T13F authorization evidence is the independently verified GrantRevoked receipt, bound to the T13 payload and all transaction identities. This receipt must be signed or authoritatively confirmed through a trust domain, account and key administration path independent of the compromised issuer/audit key. If independence cannot be established, finalization fails closed.

Lost acknowledgement is resolved by strongly reading all seven items; report success only if Grant is REVOKED, Reservation is REVOKED_HOLD and RevocationIntent is AUDIT_CONFIRMED with the exact receipt/finalization ID. Retry only the identical transaction against unchanged pending versions. If the receipt is absent, inaccessible, invalid, mismatched, or the audit sink is unavailable, keep the Grant non-consumable and Reservation fenced in REVOCATION_AUDIT_PENDING. Never make the Grant AVAILABLE to clear the pending state. Clock degradation after T13 does not block this non-time-dependent finalization.

### 16.6 T13/T13F races, expiry and consumed Grants

T6, T7 and T13 each conditionally update the same Grant and Reservation versions:

- If T6 wins, Grant is CONSUMED and Reservation is EXECUTING. T13 fails without mutation. The security system must open an execution incident; it must not reset the Grant or assume a not-yet-dispatched execution is safely cancellable. Apply the separately reviewed external authorization boundary, preserve the dispatch/OUTCOME_UNKNOWN rules, and do not redispatch.
- If T13 wins, Grant is REVOCATION_AUDIT_PENDING and Reservation is fenced. T6 fails before Execution creation or any S3 call. Duplicate T13 requests recover the same intent; no second revocation record is created.
- If T7 wins, Grant and Reservation enter grant-expiry pending. T13 fails; the existing T7/T12-G/T11/T12-R expiry lifecycle continues. If T13 wins first, T7 fails on state/version and revocation lifecycle continues.
- T13F races only with valid follow-on processing. T11 is ineligible until T13F establishes REVOKED/REVOKED_HOLD. T8N is ineligible until T11/T12-R and exact release receipt complete.
- A clock overlap does not authorize T6 or expiry. T13 is not a time-dependent authorization and remains available during clock degradation to remove authority; its state/version conditions arbitrate with T6/T7. The request records clock health and timestamp provenance rather than asserting a trusted local timestamp. T13F is likewise receipt/state based and remains eligible after clock degradation.

Revocation becomes effective only when T13 commits, not when a request is merely received or queued. If DynamoDB is unavailable or T13 loses its race to T6, the Grant may still be consumed; the service must report that revocation was not established, raise an incident, and use any separately approved external containment controls without claiming database fencing. If the initiating request arrives after T6 consumed the Grant, no Grant-revocation transaction is attempted. Record an authenticated security incident through the separate incident/audit path, inspect the existing Execution, and follow its outcome-unknown controls. A consumed Grant is never silently reset, and a revocation audit event must not falsely claim that an already-consumed capability was revoked before use.

### 16.7 Revocation release, retry and recovery

After T13F, the new T11 revocation path changes Reservation REVOKED_HOLD to RELEASE_AUDIT_PENDING only after checking exact Proposal APPROVED, Decision APPROVAL_CONFIRMED, Grant REVOKED, RevocationIntent AUDIT_CONFIRMED, and the GrantRevoked receipt. It writes the deterministic reservation-release outbox. This T11 branch has seven distinct actions: Reservation Update; Proposal, Decision, Grant and RevocationIntent ConditionChecks; GrantRevoked receipt ConditionCheck; release AuditOutbox Put.

The revocation branch of T12-R has seven distinct actions: Reservation Update to RELEASED; Proposal, Decision, Grant and RevocationIntent ConditionChecks; release and GrantRevoked AuditReceipt ConditionChecks. It requires exact versions, identities, payload digests and sink versions. The original GrantIssued receipt is retained as historical evidence but is not a revocation/release prerequisite when it may be compromised. T8N may then acquire at generation + 1, checking the exact release receipt and finalized terminal evidence. No replacement Reservation is installed during T13/T13F, audit delay, T11 or T12-R pending states.

| Failure/race | Required recovery |
|---|---|
| T13 response lost | Read Grant, Reservation, RevocationIntent and outbox. Exact pending state recovers the same revocation ID. Retry only if all original versions remain and both deterministic Put keys are absent. |
| Audit sink accepted but acknowledgement lost | Lookup same GrantRevoked audit ID/bytes; verify exact payload, then create one receipt. |
| Audit sink unavailable after T13 | Grant remains non-consumable; Reservation remains fenced; bounded retry, alert and incident escalation. No T13F/T11/T12-R/T8N. |
| T13F response lost | Strongly read all participants; recover only exact REVOKED/AUDIT_CONFIRMED state and receipt. Never revert state. |
| Clock unavailable before T13 | If trusted authentication/authorization and DynamoDB are available, T13 may commit without trusted UTC; record `UNAVAILABLE` time quality and no fabricated timestamp. If authentication itself cannot be established independently, deny the request. |
| Clock degrades after T13 but before T13F | T13F remains eligible because it has no deadline condition; verify the independent receipt and exact versions, recording degraded time quality. |
| T6/T13 race | Shared Grant/Reservation conditional updates serialize; T6 winner means consumed incident path, T13 winner means non-consumable revocation pending. No reset or redispatch. |
| T7/T13 race | Shared Grant/Reservation conditional updates serialize; winner determines expiry or revocation lifecycle, with no mixed writes. |
| DynamoDB unavailable before T13 commit | Revocation is not established. Report failure, alert, and use independently approved external containment; T6 may still win until the durable fence commits. |
| T6 wins concurrently | Treat Grant as CONSUMED; no revocation reset. Start execution incident response and preserve uncertainty fence. |
| T7 wins concurrently | Complete expiry lifecycle; no duplicate revocation event. |
| Revocation key reused with different trigger/reason | Reject and alert; retain original immutable request. |
| Revoker or audit key suspected compromised | Quarantine unverified requests/receipts; use independently controlled incident authority and audit path. Do not accept self-attestation from the compromised role/key. |
| Issuer/key quarantine races T3 | Both require the same trust-control version; if TQ wins, T3 fails; if T3 wins, the resulting Grant is still non-consumable and TQ blocks T3F. |
| Issuer/key quarantine races T3F | If TQ wins, pending Grant never becomes AVAILABLE; if T3F wins, use T13. TQ does not silently rewrite an AVAILABLE Grant. |
| T13F sees invalid historical approval/GrantIssued receipt | Preserve and label it untrusted; T13F may proceed only on the independently verified GrantRevoked receipt and exact current transaction bindings. |
| TQ/TQF audit outage or lost response | TQ commit immediately fences issuance; TQF waits for independent receipt. Strong reads and deterministic IDs recover the same operation; never restore ACTIVE or bypass receipt verification. |

### 16.8 Pre-T3F issuer/audit-key quarantine (TQ/TQF)

This lifecycle addresses compromise discovered while one or more Grants remain `ISSUANCE_AUDIT_PENDING`. It is separate from T13: T13 is explicitly AVAILABLE-only and is not reused for this state. The security control is a versioned trust registry. Every T3 and T3F transaction now requires two explicit, distinct trust records: `IssuerTrustControl` for the exact runtime issuer principal/version and `AuditKeyTrustControl` for the exact GrantIssued signing key ID/version. Missing records, stale versions, and every status other than `ACTIVE` fail closed. T3 binds those versions into Grant and outbox; T3F rechecks them atomically.

#### TQ — quarantine trust version and immediately fence T3/T3F (4 actions)

An independently authenticated security/incident principal invokes TQ through a dedicated endpoint. The principal must not be the affected issuer, the compromised key administrator, the Grant issuer, or the ordinary approval service. TQ validates the incident authorization under a separately controlled emergency policy and uses a separate audit trust domain. Trusted ingress creates and signs an immutable request envelope; caller-supplied identity, timestamp, target trust version or authorization result is never authority. Request IDs are idempotent and bind the exact target type/version, incident, evidence digest and reason. No local deadline is used. Any local clock observation is recorded with the same explicit quality fields as T13; no untrusted time is represented as trusted.

Identifiers use Section 7's canonical, versioned, domain-separated, length-delimited hash. For example, `quarantine_id = H("iam03b-trust-quarantine-v1", target_type, target_id, target_version, request_id, incident_id, payload_digest)`; `quarantine_audit_id` uses the standard `iam03b-audit-v1` construction over the event type, quarantine ID, resulting control state version and payload digest; transaction operation ID uses `iam03b-txn-v1` over TQ/TQF, the operation ID, payload digest and canonical expected-version map. Retries retain the exact signed request envelope and payload bytes.

One TransactWriteItems request for one trust-control item performs these four actions on distinct keys:

| # | Action | Logical item key | Condition and write |
|---|---|---|---|
| 1 | Update IssuerTrustControl or AuditKeyTrustControl | `TRUST#ISSUER#<canonical_principal_id>#<version>` or `TRUST#AUDIT_KEY#<key_id>#<version>` | Require exact `ACTIVE` status and expected version; set `QUARANTINE_AUDIT_PENDING`, bind deterministic quarantine ID, incident ID and payload digest, increment version. This status immediately blocks T3 and T3F for that exact trust version, even before audit delivery/finalization. |
| 2 | Put TrustIncident | `TRUST_INCIDENT#<quarantine_id>` | Require `attribute_not_exists(PK)`; store authenticated independent principal, authorization proof reference, target trust version, incident/evidence references, immutable request and time-quality fields, prior status/version, payload digest, state `PENDING`, version 1. |
| 3 | Put quarantine AuditOutbox | `AUDIT#<quarantine_audit_id>` | Require `attribute_not_exists(PK)`; store canonical immutable `IssuerTrustQuarantined` or `AuditKeyQuarantined` payload and exact digest, signed/delivered through the independent emergency audit trust domain. |
| 4 | ConditionCheck QuarantinePolicy | `TRUST_POLICY#<policy_version>` | Require the exact immutable active policy version/digest, permitted independent principal class, target scope, incident-evidence requirement and emergency authority used by trusted TQ code. |

Action count is four; the trust-control, incident, outbox and policy keys are distinct. Concurrent T3/T3F and TQ target the same TrustControl key, so exactly one transaction can satisfy its expected status/version. If TQ commits first, the issuance/finalization transaction fails. If T3 commits first, the Grant remains non-consumable pending; TQ then blocks T3F. If T3F commits first, the Grant is AVAILABLE and must use T13; quarantine does not pretend to revoke an already available Grant.

Lost TQ response is recovered by reading the exact control, incident and outbox keys. Return success only for the same quarantine ID, target version and payload. Retry only the identical operation while the original expected version applies. Conflicting idempotency reuse fails and alerts. If DynamoDB did not commit, no quarantine is established; invoke independent external incident controls and report that database fencing is unconfirmed. If the transaction committed but audit is unavailable, status remains `QUARANTINE_AUDIT_PENDING`: the fence is already effective and cannot be undone to restore availability.

#### TQF — audit-gate terminal quarantine (3 actions)

A distinct trust finalizer, not the requester or ordinary audit delivery role, verifies the exact quarantine event in the independent audit trust domain and conditionally performs: (1) Update the exact TrustControl from `QUARANTINE_AUDIT_PENDING` to terminal `QUARANTINED` at the expected version; (2) Update the exact TrustIncident from `PENDING` to `AUDIT_CONFIRMED` at its expected version; (3) ConditionCheck the exact immutable VERIFIED AuditReceipt, event type, quarantine ID, payload digest, target trust version, sink/version and verifier identity. All three keys are distinct. TQF has no current-time/deadline predicate. Lost response requires strong reads and accepts only the exact terminal control/incident/receipt combination. Missing, delayed, invalid or unavailable receipt leaves the trust version quarantined-pending and T3/T3F blocked. No manual confirmation or receipt fabrication is permitted.

#### Pending Grant, historical evidence and recovery

For any `ISSUANCE_AUDIT_PENDING` Grant bound to a quarantined trust version, the Grant record remains in that non-consumable state and its Reservation remains held. T3F cannot accept a GrantIssued receipt signed by the quarantined key or emitted by the quarantined issuer, even if structurally valid. If T7 committed first, the Grant and Reservation are already `GRANT_EXPIRY_AUDIT_PENDING`; T13 is ineligible and T12-G's ACTIVE trust-control checks fail. If T12-G committed before quarantine, Grant is `EXPIRED`, but an ensuing ordinary-expiry release is still blocked if the relied-upon GrantIssued receipt is now untrusted. This architecture deliberately chooses permanent quarantine/hold over an expiry shortcut: no execution, grant replacement, Reservation release/reacquisition, approval reuse, or automatic reissuance follows from these ordinary-expiry/quarantine combinations. The existing T7 expiry outbox and any receipt are preserved as historical evidence, but compromised GrantIssued evidence is labeled untrusted and cannot authorize T12-G, T11, T12-R or T8N. TQ/TQF quarantine evidence remains independently verifiable and proves the trust-control transition; it does not itself prove a safe Grant expiry or authorize release. This conservative hold may reduce availability and requires incident escalation; no release transaction is specified because the current architecture cannot establish a trustworthy terminalization proof for this path. A future separately reviewed recovery design would be required to change it.

#### R13 race and recovery matrix

| Ordering | Winning transaction and conditions | Grant / Reservation result | Receipt and recovery behavior | Reacquisition |
|---|---|---|---|---|
| T7 commits before TQ | T7's 9-action transaction updates Grant/Reservation and condition-checks both ACTIVE trust versions. TQ later updates one bound trust-control version ACTIVE->QUARANTINE_AUDIT_PENDING; TQF later requires its independent quarantine receipt. | `GRANT_EXPIRY_AUDIT_PENDING` / `GRANT_EXPIRY_AUDIT_PENDING`; T13 is ineligible. | Preserve T7 IDs/outbox as history; do not accept GrantIssued/expiry evidence after quarantine invalidates trust. T12-G's 8-action transaction fails at trust check and changes nothing. Retry T7/T12-G cannot overcome quarantine. TQ/TQF retries use the same signed envelope/IDs. | Permanently blocked. No T11/T12-R ordinary-expiry release, T8N, T8E or manual release. |
| TQ commits before T7 | TQ (4 actions) changes a bound trust record from ACTIVE; T7's trust ConditionCheck cannot pass. TQF (3 actions) audit-confirms via independent receipt. | If Grant was pending: `ISSUANCE_AUDIT_PENDING` / `APPROVED_HOLD`; if already available: stored state remains `AVAILABLE` / `APPROVED_HOLD`, but T6 is blocked by R12 and T13 is required for the revocation lifecycle. | T7 is not retried with relaxed conditions or substituted receipts. Pending issuance remains held. Available Grant may transition only through T13/T13F; normal expiry exception is not inferred. | Pending issuance: blocked. Available Grant: only after T13/T13F + revocation T11/T12-R + T8N. |
| T7 and TQ race | T7 ConditionChecks trust control while TQ conditionally updates the same exact trust-control item. DynamoDB serializes them: exactly one condition set can commit. | T7 wins: expiry-pending states, then permanent hold if TQ commits. TQ wins: T7 fails and original Grant/Reservation state remains. | T7/TQ response loss uses strongly consistent reads and original deterministic IDs. No retry changes the winner or trust version. | Same as corresponding ordering above. |
| T12-G races TQ after T7 | T12-G requires both bound trust controls ACTIVE, exact T7 ExpiryIntent and normal receipts. TQ updates a shared trust-control key. | T12-G wins first: Grant `EXPIRED`, Reservation remains expiry-pending; subsequent release is blocked if receipt trust is compromised. TQ wins first: Grant/Reservation remain expiry-pending and T12-G fails. | T12-G's GrantIssued receipt requirement is not waived. TQ/TQF receipt is not an expiry receipt. Preserve all history and deterministic IDs. | Permanently blocked for affected ordinary-expiry path; no T8N. |

In every case TQ is an immediate trust-control fence for T6/T3/T3F. Quarantine does not rely on asynchronous per-Grant revocation to prevent a T6 claim. The explicit permanent-hold outcome is intentional because no trustworthy expiry/release proof is defined for the compromised-receipt path; it must be reported and monitored, not repaired through manual state edits.

Issuer/key identities and version identifiers are immutable; the corresponding trust-control item advances only through conditional state/version transitions, while each transition is preserved in TrustIncident and immutable audit evidence. `QUARANTINED` is terminal for that exact issuer/key version and is never reset to ACTIVE. Recovery requires a newly provisioned principal and/or key version with separately approved provenance, independent trust-store administration and audit; it does not rehabilitate old signatures. Existing Grants, Decisions and receipts preserve their original issuer/key versions and byte-identical historical references. Suspected compromised evidence remains labeled untrusted; no trust-store update retroactively rewrites historical evidence. A fresh proposal and fresh authenticated human approval are required before any future Grant can be issued under new trust versions. There is no automatic replacement Grant.

T13/T13F are intentionally receipt-exception paths: their purpose is to remove authority when approval/GrantIssued evidence may be compromised. The independently verified GrantRevoked event is sufficient to finalize this removal because it binds immutable target records and an authorized revocation request under unaffected keys. This exception does not apply to T3F or T6, which continue to require valid approval and GrantIssued receipts and active issuer/key trust controls.

## 17. Deployment security decisions

This section incorporates deployment-level requirements while keeping each service, policy and configuration choice explicitly proposed. The recommended defaults below are not selected, deployed or approved. If a deployment choice requires changing T0-T13 semantics, revise this architecture rather than silently altering transaction behavior.

### 17.1 Clock authority, uncertainty and degraded operation

This architecture uses UTC epoch timestamps and conservative intervals; DynamoDB does not supply trusted current time. Each deadline-dependent transaction worker obtains a bounded estimate from a trusted runtime source, carrying source, observation time, uncertainty, health and time-model version. Event data, approver input and caller timestamps are never authoritative. A local monotonic clock may detect jumps and measure elapsed intervals but cannot be compared across hosts. T13 and TQ are the narrow emergency fencing exceptions defined in Sections 16.3 and 16.8; neither uses local time as authorization evidence. T13F/TQF verify receipts and state without deadline predicates. No exception applies to T6, T7 or any other time-dependent operation.

Recommended candidate: use AWS-supported time synchronization for the selected runtime. EC2-hosted workers may evaluate Amazon Time Sync Service; managed runtimes whose host clock cannot be configured require service evidence and operational measurements rather than an assumed NTP control. AWS documents leap-smear behavior for its EC2 time service; do not mix smeared and unsmeared sources without an explicit conversion model. See [Amazon Time Sync Service](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/configure-time-sync.html).

Proposed starting maximum absolute estimated error is epsilon = 1 second, pending measurement and explicit approval. It is not an AWS-wide clock guarantee. Establish the bound under normal operation, failover, load, runtime replacement, network impairment and recovery. If no evidence supports the bound, choose a runtime/source with measurable accuracy or increase the bound and accept a wider denial interval. Compute now_lower = estimate - epsilon and now_upper = estimate + epsilon. Preserve the existing rules: approval/claim requires now_upper < deadline; expiry requires now_lower >= deadline; overlap permits neither; unknown/unhealthy clock fails closed.

| Clock condition | Required behavior |
|---|---|
| Source unavailable, stale or unknown uncertainty | Stop approval, activation, consumption, expiry, release and takeover that rely on time; preserve fence and retry under operational bounds. |
| Excess skew, disagreement or backwards jump | Mark unhealthy, alert, quarantine the observation; no silent host-clock fallback. |
| Recovery | Obtain fresh healthy samples and reevaluate persisted work with original deadlines; never extend grant or infer a transition. |
| Deadline passes during outage | Reservation remains held until healthy now_lower >= deadline and normal audit/state checks pass. |

Acceptance evidence: selected runtime/source and documented semantics; telemetry and measured offsets; injected source loss, stale values, disagreement, jumps, equality and overlap tests; proof all transaction entry points reject missing/unhealthy clock evidence; owner-approved uncertainty bound and recovery SLO.

### 17.2 IAM enforcement and trusted transaction code

No untrusted client may write lifecycle records or invoke an unrestricted DynamoDB transaction proxy. A trusted service entry point validates typed inputs and constructs a fixed operation-specific transaction. Callers cannot select arbitrary keys, action lists, expressions, states, owner hashes, generations or receipt-verification outcomes.

Logical entry-point ownership:

| Operations | Permitted principal | Prohibited principals |
|---|---|---|
| T0/T1/T1F/T1X/T1E | Event intake and event recovery roles | Event producer direct table writes |
| T2/T4/T5 | Authenticated approval service / rejection finalizer | Human client direct DynamoDB writes |
| T3/T3F | Grant issuer / separate grant finalizer | Approver, dispatcher, executor |
| T3X/T7/T13/T13F | Scoped lifecycle worker / distinct revocation finalizer | General caller, grant issuer self-finalizing, receipt dispatcher |
| T6/T6F/T9/T10 | Orchestrator execution controller, one-shot dispatcher and outcome/reconciliation roles | Caller-supplied grants or direct public execution API |
| T8N/T8E/T11/T12 | Operation-specific lifecycle/recovery/finalizer roles | Manual database edit or generic operator role |
| Audit delivery/verification | Separate outbox delivery and receipt verifier roles | Business state writers self-attesting their own sink event |
| Deployment/break glass | Protected release administration / incident authority | Routine application role use or unrecorded state repair |

The human approver authenticates through the selected identity provider and authorization policy. A string identity or event field is not proof. Exact actions/resources must be defined after table/workflow selection; candidate permissions are narrowly scoped DynamoDB reads and TransactWriteItems, constrained service invocation, and audit/KMS actions only as required. Explicitly deny direct lifecycle Put/Update/Delete and batch writes to principals that do not own the transition; deny application S3 mutation while LIVE is disabled; separate trust policies, keys, accounts/resources and service APIs as needed.

IAM policy authorizes DynamoDB API calls but does not validate ConditionExpression correctness, transaction shape, state-version logic or caller input validation. Transaction-building and receipt-verification code are part of the trusted computing base. Role names alone do not enforce separation. Acceptance requires effective principal/action/resource matrices, negative tests for every forbidden operation, policy review including trust/resource/session policies and SCPs, provenance-verified immutable deploy artifacts, protected review/release, configuration integrity and independently logged break-glass access.

The IAM control boundary shall distinguish partition-key and sort-key authorization:

- `dynamodb:LeadingKeys` constrains the partition key only.
- Sort-key isolation shall be established by exact transaction SK values and fixed `PutItem`, `UpdateItem`, and
  `ConditionCheckItem` code.
- `dynamodb:EnclosingOperation` shall equal `TransactWriteItems` for every underlying item action.
- The T6 role shall receive only exact Grant, Proposal, Reservation, Execution, Approval Receipt, GrantIssued
  Receipt, Policy, Claim Outbox, Issuer TrustControl and Audit-Key TrustControl participants.
- Receipt and trust participants shall be exact identities and versions for that transaction. Broad
  `AUDIT_RECEIPT#*` or `TRUST#*` update/Put/delete permissions are not acceptable.
- Quarantine incidents, revocation intents, unrelated receipts, and unrelated lifecycle keys shall be denied.
- Permission boundaries and SCPs shall reinforce direct-mutation denial and transaction-only access.
- Effective policy behavior remains unvalidated until implementation-stage AWS policy simulation and integration tests.

Exact IAM policies, table layout, runtime identities, identity provider, approval API, workflow deployment and AWS account boundaries remain OPEN decisions. No component is represented as deployed.

### 17.3 Audit sink, WORM, receipt format and key custody

No audit service or WORM store is asserted to exist. Options include a dedicated audit ingestion service and account, a separately administered versioned S3 sink with Object Lock, or a managed logging system as supplementary evidence. Recommended candidate: isolated audit account, narrow append-only ingestion and versioned S3 objects protected with Object Lock Compliance mode only after records/legal, recovery, key and cost review. CloudTrail or operational logs may supplement but do not replace the authoritative application audit receipt.

S3 Object Lock applies retention to object versions and requires versioning; it does not prevent new versions or delete markers. Verify and bind exact object version and digest. Compliance mode prevents deletion of a protected version during retention, with significant irreversibility; it must not be enabled before retention and legal decisions. See [S3 Object Lock](https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-lock.html) and [Object Lock considerations](https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-lock-managing.html).

Each receipt binds schema/version; audit ID/event type/payload digest; associated proposal/decision/grant/execution/revocation/release IDs; canonical account/region/resource/action/context digest; reservation owner/generation; policy/TTL; exact sink/key/object version; acceptance time; verifier identity/version; verification result; signature algorithm/key ID or separately authorized authoritative lookup proof. Preserve Section 7's canonical versioned, domain-separated, length-delimited hashing. A Boolean confirmation or signature alone does not establish correct payload or durable retention. Receipt verifier independently fetches/authenticates sink evidence and conditionally creates an immutable receipt. No TTL while a receipt may support authorization/recovery. Retention duration, legal hold, replication, backup/restore and historical key retention are open records decisions.

Separate audit delivery, receipt verification, transaction finalization, signing-key administration and application grant roles. Key rotation preserves historical verification; suspected key compromise triggers quarantine/revalidation, not blind trust in old signatures. During sink outage, retry same deterministic ID and bytes; lost acknowledgements require lookup by same ID and exact digest/version. Unknown or unverifiable outcome keeps Grant/Reservation pending and non-consumable; no manual confirmed flag or receipt fabrication.

Acceptance evidence: attempted overwrite/delete and unexpected-version tests; retention and policy configuration; account/role separation; wrong-ID/digest/context/key/signature tests; key rotation and historical verification; outbox duplicate/lost-ack/outage recovery; independent policy and restore review.

### 17.4 Lifecycle scheduling, bounded retries and escalation

Scheduler technology remains open. Recommended candidate is expected-due event scheduling plus an independent periodic due-item sweep. Both invoke the same idempotent transaction-specific operation using deterministic IDs and current state/version conditions. A scheduler message is only a wake-up hint, never authority. One-shot timers alone are insufficient for missed work recovery.

Lifecycle ownership follows transaction-specific roles: T3F/T3X issuance/approval expiry; T7 Grant expiry; T13/T13F revocation; T8N reacquisition; T8E authorized early recovery; T11 release intent; T12 finalization. Outbox dispatch and receipt verification remain separate. No lifecycle worker may force state or release without required receipts.

Retry policy: transient throttling/network/5xx uses exponential backoff with jitter, bounded by both attempt and elapsed-time budgets, same operation ID and byte-identical payload. Lost acknowledgement uses authoritative lookup. Conditional conflict requires reread/classification, not relaxed conditions. Validation, signature, identity, context or payload mismatch is quarantined as a security failure. Exhausted retries move delivery work to monitored quarantine/DLQ and open incident; DLQ is not completion and re-drive must resume the same deterministic operation after authorized review. Unknown external AWS outcomes never auto-redispatch.

Monitor pending approval/issuance/revocation/expiry/finalization age; outbox lag; receipt verification lag; expired pending Grants; reservations held past SLO; scheduler sweep lag; transaction conflicts; clock health; DLQ/quarantine depth; OUTCOME_UNKNOWN executions; direct access denials; policy/config changes; any S3 write while LIVE disabled. Candidate alert rule pending approval: page when pending age exceeds 2x its approved SLO and open incident when deadline-sensitive pending state persists beyond deadline plus one SLO; immediate incident for invalid receipt, tampering, unauthorized transition or unexpected LIVE call. Numeric SLOs, retry budgets, escalation and on-call ownership remain OPEN.

Audit outage preserves pending state and reservations; stop new Grant availability/consumption/release transitions requiring unverifiable audit. Notify service and audit owners through an independent channel. Resume only after sink integrity and exact receipt verification recover. Acceptance tests cover duplicate/missed schedules, restart, poison events, outage, retry exhaustion, recovery, alarms and proof no pending state is force-advanced.

### 17.5 External S3 authorization boundary and LIVE gate

DynamoDB generation fencing cannot prevent a paused worker from resuming with previously obtained authority and calling S3. A pre-call database check still leaves a pause/network gap. No exactly-once S3 guarantee is made, and no automatic redispatch follows an ambiguous request.

Candidates, none selected:
- **Short-lived scoped STS credentials:** reduce exposure but a paused worker may use them until expiry; duration is not generation binding and does not cancel accepted requests. AWS AssumeRole sessions may be 15 minutes to the configured role maximum (up to 12 hours); role chaining is capped at one hour. Session revocation is policy-based and has propagation considerations. [AssumeRole](https://docs.aws.amazon.com/STS/latest/APIReference/API_AssumeRole.html), [revoke role sessions](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_use_revoke-sessions.html).
- **Trusted S3 execution broker:** worker has no direct credentials/network path; broker checks live execution at request admission. A broker that pauses after checking but before forwarding retains a check/use race. Must own credentials, constrain egress, serialize/fence requests and prove stale admission/forwarding cannot occur.
- **Dynamic IAM/resource policy:** scope principal/action/resource and deny invalidated sessions, but ordinary policy does not atomically read current DynamoDB generation; propagation and in-flight operations must be measured.
- **Dedicated restricted remediation service:** reduces blast radius, but a paused service with valid authority may resume; isolation alone is not fencing.
- **Signed/expiring per-request token:** not sufficient unless the actual S3 boundary validates current generation/revocation; otherwise it may be replayed during validity.
- Other mechanisms must satisfy the same adversarial properties; none is presumed available.

LIVE remains disabled until separate security review demonstrates: no worker bypass through direct credentials/alternate roles/network; per-request binding to canonical account/region/resource/action/configuration/proposal/context/execution/generation; stale worker cannot initiate a new unauthorized mutation after invalidation; credential/revocation/broker/propagation/timeouts measured; ambiguous outcomes stay fenced without blind retry; audit event correlation; and adversarial pause/resume/revocation tests at deployed-equivalent boundary. If no solution can demonstrate the stale-worker property, retain DRY_RUN and fail closed. No policy recommendation in this document authorizes LIVE or production readiness.

## 18. Cross-reference and action-count register

Counts below are transaction actions, not the number of logical fields written. Each number is subject to the distinct-item rule; no action may duplicate an item key in the same transaction.

| Transaction | Actions |
|---|---:|
| T0/T1/T1F/T1X/T1E | 3/5/4/4/5 |
| T2/T3/T3F/T3X | 5/9/8/6 |
| T4/T5/T6/T6F/T7 | 4/3/10/4/9 |
| T8N/T8E | 10/11; 11/12 |
| T9I/T9F/T9C/T9CF | 3/3/5/5 |
| T10R definitive/DRY_RUN/ambiguous; T10F | 3/3/4; 3 |
| T11 normal/approval-expiry/rejection/grant-expiry/revocation/execution | 5/6/5/7/7/7 |
| T12-P/T12-A/T12-G | 4/6/8 |
| T12-S pending approval/approval pending/rejection pending/rejection final | 4/6/6/6 |
| T12-R normal/approval-expiry/rejection/grant-expiry/revocation/execution | 5/6/5/7/7/7 |
| T13/T13F | 7/7 |
| TQ/TQF per issuer or key trust-control item | 4/3 |

T6's eight-action count is historical v1.5/v1.6 behavior only and is superseded in current v1.7.1 by ten actions on ten distinct logical item keys (requiring ten distinct physical keys in the selected DynamoDB schema), enumerated in Section 15.9. Earlier six-action formulations are also historical and superseded, not the current design. T7=9 and T12-G=8 are fully enumerated. The current DynamoDB service limit is 100 actions/items per TransactWriteItems request, with an aggregate transaction size limit of 4 MB; each operation must remain within limits and must target distinct items in the same AWS account and Region. Revalidate service limits before implementation. This count and all related key/schema statements are documentation requirements, not evidence that a production table or effective IAM policy is implemented.

Key concurrency pairs:
- T2/T4/T1E/T1X arbitrate by exact Proposal and Reservation state/version.
- T3/T3X/T8E arbitrate by Proposal/Reservation and absence/presence of Grant.
- T3F/T7 arbitrate on Grant and Reservation with complementary time predicates.
- T6/T7/T13 arbitrate on Grant and Reservation state/version; TQ additionally arbitrates with T3/T3F/T6/T7/T12-G on shared trust-control items.
- TQ/T6 are serializable through exact ACTIVE trust-control ConditionChecks; TQ first blocks the T6 transaction before any Grant/Reservation/Execution/outbox write, while T6 first commits a consumed Grant and then requires the existing execution incident path.
- T7/TQ/T12-G use the same trust-control versions. Where quarantine invalidates ordinary-expiry evidence, the outcome is a permanent hold, never an inferred revocation-release exception.
- T8N/T8E eligibility is disjoint; T8E races T5 only on old proposal/decision while preserving historical rejection.
- T11/T12-R require terminal records/receipts and cannot compete with T8E for the same reservation state.
- T9CF one-shot permit consumption does not fence a paused worker at the S3 API boundary.
- T13F precedes revocation T11; T12-R precedes T8N. Audit loss stalls the sequence and does not authorize manual release.

### 18.1 Required adversarial outcome matrix (R12-R16)

| Scenario | Winning transaction / Grant and Reservation result | Receipt requirements | Retry / reacquisition result |
|---|---|---|---|
| 1. TQ wins against T6 | TQ updates a Grant-bound trust control to `QUARANTINE_AUDIT_PENDING`; Grant storage may remain `AVAILABLE`, but is effectively non-consumable; Reservation remains `APPROVED_HOLD`. T6 fails atomically before consuming or creating Execution. | TQ uses independent quarantine audit; TQF requires its VERIFIED receipt. No GrantIssued/approval receipt can override quarantined trust. | Retry T6 always fails until a separately trusted new proposal/grant exists. No release/reacquisition for this Grant until T13/T13F + revocation T11/T12-R + T8N. |
| 2. T6 commits before TQ | T6 commits `CONSUMED` / `EXECUTING` with one Execution. Later TQ quarantines trust but cannot undo execution. | T6 must verify approval and GrantIssued receipts and both ACTIVE trust controls at commit. TQ requires independent quarantine receipt. | Never reset Grant. Existing execution incident/OUTCOME_UNKNOWN rules apply. No reservation release/reacquisition until terminal execution evidence and normal audit release. |
| 3. TQ vs T3 and T3F | Shared trust-control version orders each race. TQ first: T3 fails or pending T3 Grant stays non-consumable and T3F fails. T3 first: Grant remains `ISSUANCE_AUDIT_PENDING`; TQ blocks T3F. | T3 requires verified approval receipt; T3F requires verified GrantIssued receipt and ACTIVE controls; TQF uses independent quarantine receipt. | Pending Grant and held Reservation are not retried into availability; no reissuance or approval reuse. |
| 4. T3F commits immediately before TQ | T3F wins before the trust-control update: Grant `AVAILABLE`, Reservation `APPROVED_HOLD`. TQ then quarantines; T6's exact trust checks now fail. | T3F required approval and GrantIssued receipts plus ACTIVE controls at commit. TQF requires independent receipt. | Invoke T13/T13F for audit-gated terminal revocation; no asynchronous-only protection is relied upon for T6. T8N only after revocation T11/T12-R receipts. |
| 5. T7 commits before TQ | T7 wins with Grant/Reservation `GRANT_EXPIRY_AUDIT_PENDING`; later TQ prevents T12-G. T13 is ineligible. | T7 originally required approval/GrantIssued receipts and ACTIVE controls. After quarantine, those receipt references are retained as untrusted; they cannot authorize T12-G/T11/T12-R. TQF requires independent receipt. | Permanent Reservation hold. T7/T12-G retries fail; no T11/T12-R/T8N/T8E/manual release. |
| 6. TQ commits before T7 | TQ wins on trust-control; T7 fails its ACTIVE ConditionCheck. Pending Grant remains `ISSUANCE_AUDIT_PENDING`/`APPROVED_HOLD`; already AVAILABLE remains stored `AVAILABLE` but cannot be consumed. | TQF independent receipt. T7's approval/GrantIssued evidence is not used to bypass trust state. | Pending Grant: permanent hold. Available Grant: T13/T13F and revocation release path, then T8N if all receipts verify. |
| 7. Simultaneous T7/TQ | DynamoDB condition ordering yields one winner on the shared trust-control item. T7-first produces expiry-pending and then permanent hold if TQ commits; TQ-first leaves original Grant state and causes T7 failure. | T7 uses normal expiry receipts only if its ACTIVE checks succeed; TQ/TQF use independent quarantine receipt. | Strong-read deterministic recovery; no mixed state repair or reacquisition on the ordinary-expiry path. |
| 8. T12-G races TQ | T12-G-first changes Grant to `EXPIRED` and confirms ExpiryIntent; TQ later makes receipt trust suspect and blocks ordinary release. TQ-first makes T12-G fail with Grant/Reservation unchanged at expiry-pending. | T12-G always requires GrantIssued and expiry receipts plus active trust. TQF receipt is not an expiry receipt. | If affected evidence becomes untrusted, permanent Reservation hold; no revocation exception is borrowed for ordinary expiry. |
| 9. T12-R after issuer/key compromise (revocation branch) | After T13F, T11/T12-R may advance `REVOKED_HOLD -> RELEASE_AUDIT_PENDING -> RELEASED` only on their exact state/version checks. | GrantRevoked and reservation-release receipts mandatory; compromised approval/GrantIssued receipts are not prerequisites. Proposal, Decision, Grant, RevocationIntent and generation identities/versions remain mandatory. | T8N may reacquire only after T12-R and exact receipts; increment generation once. |
| 10. T13F with untrusted/absent historical GrantIssued evidence | T13F may finalize `REVOCATION_AUDIT_PENDING -> REVOKED` and Reservation to `REVOKED_HOLD` if exact business records and revocation intent match. | Independent VERIFIED GrantRevoked receipt mandatory. Historical approval/GrantIssued receipt references stay preserved/untrusted and are not checked. | Lost response reads exact terminal state; revocation T11/T12-R then T8N remain gated. |
| 11. T13F with invalid/compromised GrantRevoked evidence | No finalizer transaction commits; Grant remains non-consumable `REVOCATION_AUDIT_PENDING`, Reservation remains fenced. | Invalid, missing, wrong-key, wrong-payload or compromised-domain GrantRevoked evidence fails verification; no boolean/manual confirmation. | Retry same audit ID/evidence after independent verification recovery; no release/reacquisition. |
| 12. T13F with unavailable clock | T13F proceeds without a deadline predicate or local UTC timestamp if receipt and state checks are valid. | Exact independent GrantRevoked receipt remains mandatory. | Deterministic retry; no clock degradation relaxes T6/T7 checks. |
| 13. Audit outage during quarantine/expiry | TQ's committed control state immediately blocks T3/T3F/T6; TQF/T7/T12-G/release finalizers remain pending or fail closed. | Quarantine receipt unavailable means no TQF. Ordinary expiry receipt cannot substitute for it or for compromised GrantIssued evidence. | Same deterministic outbox/receipt recovery; permanent hold where ordinary expiry evidence is invalidated. |
| 14. Lost TQ/TQF/T7/T12-G response | Winner is determined only by strongly reading exact participant keys/versions and deterministic IDs. | Reuse exact signed request/outbox bytes; receipts are never regenerated with a new identity. | Retry only identical operation while preconditions remain. If TQ won, T7/T12-G cannot retry through quarantine. |
| 15. Duplicate/conflicting idempotency requests | Identical TQ/T13 request returns the same intent; conflicting reuse fails without mutation. Duplicate finalizers do not repeat transitions. | Same audit ID/payload only; conflicting digest is an integrity incident. | No new grant/release/reacquisition from a duplicate. |
| 16. Concurrent T6 after quarantine | Any T6 that observes a quarantined/pending trust control fails its ConditionCheck before writes; multiple attempts all fail. | No receipt can override non-ACTIVE trust. | No Execution is created; existing grant state remains fenced pending T13 if AVAILABLE. |
| 17. Issuer-only, key-only, or combined quarantine | Each TQ targets one exact control/version; either issuer or key non-ACTIVE is sufficient to block T3/T3F/T6. Combined case performs two separately authorized/idempotent TQ transactions; after the first commits, affected operations already fail. | Each TQ/TQF pair has its own deterministic incident/event/receipt bindings. | No stale trust version is restored. New key/principal requires fresh trust enrollment and fresh human approval. |
| 18. Release/reacquisition after a new recovery path | v1.7.1 defines no safe recovery release path for compromised ordinary expiry; state remains fenced. Revocation path is the only applicable release path when Grant was AVAILABLE and T13/T13F succeeds. | Ordinary expiry requires original verified GrantIssued/expiry evidence; revocation requires GrantRevoked plus release receipts. | No reacquisition from the permanent-hold path. Revocation-path T8N requires exact T12-R, Grant `REVOKED`, RevocationIntent and receipts. |

This matrix does not promise a safe release where trustworthy evidence is unavailable. The permanent hold is an explicit availability cost, not a terminal success claim.

## 19. Unresolved decisions and dependencies

1. Identity provider, authenticated approval API, MFA, approver authorization and separation of duty.
2. Runtime/workflow platform and clock evidence; approved skew bound, health thresholds and recovery SLO.
3. Single-/multi-table/account layout and exact effective IAM policy; whether application-level transaction-shape trust is acceptable or a narrower service boundary is required.
4. Audit sink/account, authoritative receipt mechanism, WORM mode/retention/legal hold, replication/recovery and key custody.
5. Scheduler, retry budget, queue/DLQ retention, alert thresholds, service SLO, on-call ownership and authorized re-drive procedure.
6. Policy that maps incident, fraud, policy change, resource compromise, issuer/key compromise and administrative cancellation to mandatory or optional revocation; scope and dual-control thresholds.
7. Revocation requester identity policy, emergency principal scope, revocation request idempotency retention, and post-incident review ownership.
8. Deployment of the versioned IssuerTrustControl/AuditKeyTrustControl registry, independent trust administrators, compromise evidence thresholds, key/issuer version lifecycle, and operational escalation/SLO for permanently held `ISSUANCE_AUDIT_PENDING` Grants after TQ. The state/transaction behavior is defined in Section 16.8, but these deployment controls are not selected or implemented.
9. What operational evidence establishes that a T9CF recipient is unable to resume after a pause; this is not solved by DynamoDB. LIVE remains blocked until a separately reviewed enforceable external boundary exists.
10. Post-consumption security incident response, including containment and reconciliation for an already CONSUMED Grant; do not reset Grant or assume execution cancellation.
11. Cross-Region recovery, privacy/data classification, evidence retention, service quotas and cost.
12. Independent security review of implementation, IAM, cryptographic receipt trust and deployed adversarial tests.

Dependencies include approved threat model and data classification, account/network design, selected runtime/workflow, identity provider, audit/records/legal stakeholders, key-management owners, operational SLO/on-call plan, and a test environment capable of exercising the actual authorization boundary.

## 20. Status and implementation boundary

This remains a documentation-only architecture proposal. It does not authorize implementation, select or deploy AWS services, approve IAM policies, or assert production readiness. The repository implementation remains a synchronous local prototype with process-local state, local audit logging, mocked AWS-facing tests, no authenticated human approval, no audit-confirmed production grant issuer, no durable/distributed approval state, and no orchestrator grant handoff. The current orchestrated remediation path fails closed and cannot reach post-remediation verification without a valid grant. LIVE S3 remains disabled; DRY_RUN remains non-mutating.

Source documents (unpublished historical/internal baselines): `IAM-03B-v1.7.md`, `IAM-03B-v1.4.md`, and `IAM-03B-deployment-security-decisions.md`. v1.7.1 is a separate documentation correction copy and does not alter v1.7. The deployment decisions and recommendations remain proposed choices in Section 17; they are not approved deployment decisions.



