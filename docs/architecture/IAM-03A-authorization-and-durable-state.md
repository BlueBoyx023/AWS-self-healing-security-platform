# IAM-03A — Authorization and Durable State Design

**Project:** AWS Self-Healing Security Platform
**Milestone:** IAM-03A
**Status:** Approved architecture baseline; implementation gates remain
**Scope:** Read-only design. This document describes proposed behavior and does not assert that it is implemented.

## 1. Approved architecture baseline

- One AWS account and initially one Region.
- AWS Step Functions Standard is the workflow controller.
- Separate Lambda execution roles for Orchestrator, Authorization and Claim, Remediation, Verification, and Metrics Publisher.
- The orchestrator is not an authorization authority.
- The original EventBridge event is the trusted workflow input.
- Authorization and Claim independently validates the event and creates a one-use authorization grant.
- Remediation independently validates and consumes the grant before an S3 API call.
- The only permitted remediation action is `BLOCK_PUBLIC_ACCESS_V1`.
- DynamoDB is the candidate durable state store.
- Only Remediation has S3 write permission; Verification has read-only S3 permission.

The existing implementation is not the approved architecture. See [Existing repository behavior](#2-existing-repository-behavior) for the inspected baseline and gaps.

## 2. Existing repository behavior

| Area | Existing behavior | Gap against this design |
|---|---|---|
| Event validation | `lambda/remediation_engine/event_validator.py` checks EventBridge ID, source, detail type, region, noncompliance, S3 bucket resource type, and bucket name. | No account validation, approved bucket ARN mapping, approved rule enforcement, event replay-age check, or execution binding. Existing fixture omits account and event time. |
| Authorization | `lambda/remediation_engine/policy_engine.py` checks the resource type and membership in a bucket-name set supplied by the caller. | The caller-supplied allowlist is not independent authorization and does not bind account, region, event, action, or execution. |
| Orchestration | `lambda/remediation_engine/orchestrator.py` validates, claims an event, checks the allowlist, invokes remediation, invokes verification for live runs, logs audit, and publishes metrics. Clients, dry-run mode, and allowlist are supplied to it. | Combines decisions and calls; no Step Functions execution identity, grant lifecycle, or lease renewal. Current flow uses the same supplied S3 client for remediation and verification. |
| Idempotency and lease | `lambda/remediation_engine/idempotency.py` uses a process-local dictionary and thread lock, 60-second leases, random owner tokens, ownership-checked completion/failure, and expired-lease recovery. | Not durable or shared across Lambda environments. No renewal or monotonic fencing generation. Recovery cannot stop an already-issued S3 request. Reset deletes failed-event history. |
| Remediation | `lambda/remediation_engine/remediation_engine.py` calls `put_public_access_block` with all four flags enabled; dry-run defaults to true. | No grant validation/consumption, bucket-owner check, or event/execution binding. |
| Verification | `lambda/remediation_engine/verification_engine.py` calls `get_public_access_block` and checks the four flags. | No independent role in the existing orchestration path and no binding to event, execution, attempt, or generation. |
| Audit | `lambda/remediation_engine/audit_logger.py` appends JSONL to local `logs/audit.jsonl`. | Not a shared durable record; it omits execution ARN, attempt, grant, digest, and generation. |
| Tests | Existing tests cover local validation, idempotency, recovery, remediation, verification, and local audit behavior. | No durable cross-process coordination, grant lifecycle, renewal, or AWS integration tests. Orchestrator tests often mock validation and use only an event ID. |

## 3. Authorization and grant design

### 3.1 Trust and identity model

```mermaid
flowchart LR
    EB[EventBridge: configured Config rule target]
    SFN[Step Functions Standard\nworkflow controller]
    ORCH[Orchestrator Lambda\nseparate role]
    AUTH[Authorization and Claim Lambda\nseparate role]
    REM[Remediation Lambda\nonly S3 writer]
    VER[Verification Lambda\nS3 read only; trusted finalizer]
    MET[Metrics Publisher Lambda\nseparate role]
    DDB[(DynamoDB candidate state store)]
    S3[(Approved S3 bucket)]

    EB -->|original event starts execution| SFN
    SFN --> ORCH
    SFN -->|original event + execution context| AUTH
    AUTH -->|claim and one-use grant| DDB
    SFN -->|grant reference + execution context| REM
    REM -->|validate and consume grant| DDB
    REM -->|BLOCK_PUBLIC_ACCESS_V1| S3
    SFN --> VER
    VER -->|read public-access block| S3
    VER -->|evidence + conditional VERIFIED| DDB
    SFN --> MET
```

Step Functions retains the original EventBridge event and passes it independently to Authorization and Claim. The execution ARN comes from Step Functions context, not an orchestrator-created field. Event fields alone are not cryptographic proof of provenance: protect the EventBridge target, state-machine start path, and workflow definition.

### 3.2 Independent authorization decision

Authorization and Claim must:

1. Validate source, detail type, ID, account, region, rule, resource type, compliance result, and bucket identity.
2. Resolve the event to an exact approved bucket ARN using configuration controlled separately from orchestrator inputs.
3. Bind the mapping to account, region, Config rule, resource type, bucket, and permitted action.
4. Accept only `BLOCK_PUBLIC_ACCESS_V1`.
5. Atomically claim the event and per-bucket lock and create an attempt and grant.
6. Bind the grant to the event key and payload digest, account, region, bucket ARN, action, Step Functions execution ARN, attempt, owner token, fencing generation, expiry, and policy version.

The grant reference is only a lookup key. Remediation fetches and conditionally consumes the durable grant, checking every binding and confirming that it is issued and unexpired. Remediation should also use S3 expected-owner request parameters where supported. This is a second resource-identity check, not a substitute for authorization.

### 3.3 Enforcement categories

- **IAM-enforced:** Separate roles; worker invocation restrictions; remediation S3 write scope; verification read-only S3 access; DynamoDB table/key access after transaction patterns are validated.
- **Application-enforced:** Event validation, resource mapping, fixed action, payload digest, grants, idempotency, leases, fencing, state transitions, and evidence binding.
- **Infrastructure-enforced:** Protected EventBridge target and state-machine definition, invocation policies, account/Region boundaries, and logging configuration.
- **Operationally enforced:** Reviewed mapping changes, deployment approvals, monitoring, break-glass process, and periodic permission validation.

A compromised orchestrator may disrupt a workflow or request an already-authorized operation. It must not be able to mint grants, change approved mappings, or broaden a grant’s resource/action.

## 4. Event identity and replay protection

Use a versioned identity key:

```text
eventKey = SHA-256("event-key-v1" || canonical(account, region, source, eventbridge-id))
```

Use a separate digest over the complete original event:

```text
payloadDigest = SHA-256(UTF-8(JCS(original EventBridge JSON)))
```

Use a defined canonical JSON scheme such as [RFC 8785](https://www.rfc-editor.org/rfc/rfc8785). Include `id`, `source`, `detail-type`, `account`, `region`, `time`, `resources`, and all `detail` fields. Do not hash a transformed orchestrator payload.

- Same key and digest: return existing durable status; do not create another claim.
- Same key and changed digest: reject as an integrity conflict; preserve the original record.
- Duplicate while in progress: return in-progress; do not start parallel remediation.
- Keep tombstones for at least the maximum replay, redrive, and manual replay horizon. To reject replay indefinitely, retain an identity tombstone indefinitely or consult an archive that preserves it.
- DynamoDB TTL is eventual cleanup only; it is not the lease or replay authority.

## 5. DynamoDB data model

### 5.1 Candidate table and keys

One table is the initial candidate. Use separate partition-key namespaces so IAM `dynamodb:LeadingKeys` conditions can scope item classes. Avoid indexes in the initial design; use direct-key reads and transactions. Each logical item has a distinct partition key so one transaction can address each item once.

| Item | Partition key | Sort key | Purpose |
|---|---|---|---|
| Event state | `EVENT#<identity-hash>` | `STATE` | Durable idempotency, digest, current state, execution and attempt |
| Attempt | `ATTEMPT#<identity-hash>#<attempt>` | `STATE` | Per-attempt status and immutable history |
| Grant | `GRANT#<grant-id>` | `AUTH` | One-use authorization lifecycle and binding |
| Bucket lock | `BUCKET#<bucket-identity-hash>` | `LOCK` | Serializes remediation for one bucket across event IDs |
| Verification evidence | `EVIDENCE#<identity-hash>#<attempt>` | `RESULT` | Verifier, resource, action, execution, observed flags, generation |

Use a versioned, unambiguous encoding before hashing. Keep original identity fields as attributes. Do not use a display bucket name alone as the lock identity.

One table simplifies transactions but shares its table ARN. Key conditions can narrow access to partition-key namespaces; they do not enforce valid application state transitions. A multi-table design can isolate grants and evidence by table ARN, at additional resource and deployment cost. Transactions can span tables in the same account and Region. Revalidate least privilege if the table layout changes.

### 5.2 Record attributes

Event, attempt, grant, and lock records should carry the fields needed for their own conditions and audit trail, including:

- Event key, original EventBridge ID, payload digest, source, account, region, and rule.
- Approved bucket ARN, resource type, and fixed action.
- Execution ARN, attempt number, owner token (or its digest), fencing generation, lease expiry, and state/version.
- Grant ID, grant status, issue/consume time, expiry, and policy version.
- Remediation outcome, verification evidence reference, and timestamps.
- Retention/TTL attribute only after the replay and audit retention horizon.

## 6. Transaction specifications

The expressions below are representative; production names and placeholders must be validated. Define `:now` as caller-supplied epoch seconds, `:expiry = :now + :lease`, `:token` as high-entropy random data, and `:generation` as the current generation plus one. DynamoDB conditions do not provide a trusted server clock; clock skew must be bounded.

Every multi-item operation below uses `TransactWriteItems`. No transaction targets one item more than once. DynamoDB transactions are atomic, support up to 100 actions/4 MB, and operate only within one account and Region. A client request token provides a 10-minute idempotency window, not durable event deduplication. See [transaction behavior](https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/transaction-apis.html) and the [TransactWriteItems API](https://docs.aws.amazon.com/amazondynamodb/latest/APIReference/API_TransactWriteItems.html).

### 6.1 Initial claim, lock acquisition, and grant creation

These steps are a single transaction; do not perform a lock read followed by a separate claim write.

**API:** `TransactWriteItems`

1. `Put` event state with `ConditionExpression: attribute_not_exists(PK)`; set `AUTHORIZED`, digest, execution, attempt 1, approved bucket ARN, action, and policy version.
2. `Update` bucket lock with `SET #owner = :exec, #token = :token, #expiry = :expiry, #generation = if_not_exists(#generation, :zero) + :one, #state = :locked`; condition `attribute_not_exists(#expiry) OR #expiry < :now`.
3. `Put` attempt 1 with `attribute_not_exists(PK)`; set `CLAIMED`, owner, token, generation.
4. `Put` grant with `attribute_not_exists(PK)`; set `ISSUED` and all grant bindings.

**Success:** All items commit; return grant reference and generation.
**Conditional failure:** Transaction cancels wholly; no partial event, lock, attempt, or grant.
**Conflict/retry:** Back off and retry conflicts. Classify condition failures from durable items; do not treat them as transient conflicts.

### 6.2 Duplicate event handling

After failed claim, use strongly consistent `GetItem` on the event state to classify the existing item. Same digest returns current state; changed digest is rejected. No write is made for an identical duplicate. This read classifies an atomic claim failure; it does not replace the conditional claim transaction.

### 6.3 Grant consumption

**API:** `TransactWriteItems`

1. `Update` grant to `CONSUMED`; condition `#state = :issued AND #expiry > :now AND #eventKey = :eventKey AND #digest = :digest AND #exec = :exec AND #attempt = :attempt AND #bucketArn = :bucketArn AND #action = :action AND #token = :token AND #generation = :generation`.
2. `Update` attempt to `REMEDIATION_IN_PROGRESS`; condition on `CLAIMED` and matching execution, attempt, token, generation.
3. `Update` event to `REMEDIATION_IN_PROGRESS`; condition on `AUTHORIZED` and matching digest, execution, attempt, token, generation.

**Success:** The grant cannot be consumed again.
**Failure:** Any mismatch cancels all writes; Remediation must not call S3.
**Retry:** For an ambiguous result, retry identical parameters with the same transaction token or read durable state first. `CONSUMED` never authorizes a second attempt.

### 6.4 Lease renewal

**API:** `TransactWriteItems`

1. `Update` lock: set new expiry and renewal time; condition `#owner = :exec AND #token = :token AND #generation = :generation AND #expiry > :now`.
2. `Update` event or current attempt with matching expiry/time; condition on active state, execution, token, and generation.

**Success:** Both items renew. **Failure:** Neither renews; worker stops initiating external actions. Renewal must cover remediation and verification.

### 6.5 Expired lease takeover and fencing

Expiry does not establish whether the former worker’s S3 request completed. Reconcile S3 before issuing a new remediation grant/action.

**API:** `TransactWriteItems`

1. `Update` lock with new owner/token/expiry and `SET #generation = #generation + :one`; condition `#expiry < :now AND #generation = :observedGeneration`.
2. `Update` event to recovery/new-attempt state; condition on matching digest, recoverable state, and prior generation.
3. `Put` new attempt; condition `attribute_not_exists(PK)`.
4. If old grant is still `ISSUED`, update it to `REVOKED` conditioned on old state/generation.
5. Put a new grant only after reconciliation determines action remains needed.

All token/generation-conditional writes from the old owner fail after takeover. Fencing protects durable state, not an S3 request already issued.

### 6.6 Remediation completion

After S3 returns success, use `TransactWriteItems`:

1. `ConditionCheck` lock: matching owner, token, generation, and `expiry > :now`.
2. `Update` attempt to `REMEDIATED`; condition on `REMEDIATION_IN_PROGRESS`, grant, and generation.
3. `Update` event to `REMEDIATED`; condition on `REMEDIATION_IN_PROGRESS`, digest, and generation.

If ownership is no longer valid, no completion is written. Recovery reconciles S3; it cannot infer that the call was canceled.

### 6.7 Verification evidence, authoritative `VERIFIED`, and lock release

**Recommended authority:** Verification Lambda (Approach A in [Section 7](#7-verified-authorization-boundary)).

After a successful S3 read, one `TransactWriteItems` call performs:

1. `Put` immutable evidence with `attribute_not_exists(PK)`. Evidence binds event key/digest, execution, attempt, bucket ARN, action, generation, verifier identity/version, observed flags, and time.
2. `Update` event to `VERIFIED` with evidence reference; condition on `REMEDIATED` and matching event key, digest, execution, attempt, bucket, action, and generation.
3. `Update` attempt to `VERIFIED`; condition on `REMEDIATED` and matching execution, attempt, token, and generation.
4. `Update` bucket lock to `RELEASED` or remove owner/lease fields; condition on matching owner, token, generation, and live lease.
5. `ConditionCheck` grant is `CONSUMED` and matches the binding/generation.

All keys are distinct. If a condition fails, no evidence, verified state, or release is committed. Use a unique evidence item per attempt so stale evidence cannot overwrite current evidence.

Verification mismatch or timeout never produces `VERIFIED`. Record `UNVERIFIED` or retryable failure through a separate conditional transition, retaining the lock while retries remain. Release after terminal failure only when the workflow has recorded terminal status and active tasks have stopped.

### 6.8 Lock release after terminal failure

Use a conditional transaction only after terminal failure is durable and no remediation/verification task can continue. Release condition must match the current owner token and generation and terminal event state. A stale worker cannot release a newer owner’s lock.

## 7. `VERIFIED` authorization boundary

| Approach | Trust boundary | Implications | Assessment |
|---|---|---|---|
| **A. Verification Lambda creates evidence and finalizes** | Verifier code and role are trusted to read S3 and record the observation. | Only Verification can create evidence and transition to `VERIFIED`; transaction binds event, execution, attempt, bucket, action, grant, and generation and releases the lock atomically. | **Recommended**; stays within approved component set. A compromised verifier can lie within its authority. |
| **B. Separate finalization component** | Verifier observes; finalizer validates evidence and finalizes. | Adds a Lambda, role, invocation path, and implementation dependency. Does not help if evidence writers are not restricted. | More separation, but requires architectural approval. |
| **C. Step Functions result plus separate durable evidence** | State-machine definition and execution role control workflow progression. | Protect the definition; a definition change could skip verification. Evidence still needs a protected writer. | Useful workflow gate, not sufficient as the only authority for durable `VERIFIED`. |

Step Functions should require verifier success before reporting workflow success. The durable transaction remains authoritative. IAM cannot prove that the verifier actually observed S3; that depends on isolated role, code integrity, invocation restrictions, and evidence binding.

## 8. Component-level DynamoDB permission derivation

For transaction items, IAM authorization uses the underlying item actions (`GetItem`, `PutItem`, `UpdateItem`, `DeleteItem`, and `ConditionCheckItem` as applicable); there is not a separate transaction-item grant that replaces those permissions. `dynamodb:LeadingKeys` can be evaluated per item in transactional requests. See [DynamoDB transaction IAM behavior](https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/transaction-apis-iam.html) and [fine-grained access control](https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/specifying-conditions.html).

No indexes are proposed, so the resource is the table ARN only. No `Query`, `Scan`, table administration, backup, TTL configuration, or index permissions are implied.

| Component | SDK/API usage | Candidate IAM action | Key scope | Purpose |
|---|---|---|---|---|
| Authorization and Claim | `GetItem` event/lock/grant | `dynamodb:GetItem` | `EVENT#*`, `BUCKET#*`, `GRANT#*` as required | Classify duplicates and inspect state after claim failure. |
| Authorization and Claim | Transaction puts event/attempt/grant; updates lock/state | `dynamodb:PutItem`, `dynamodb:UpdateItem` | Relevant event, attempt, grant, bucket prefixes | Claim atomically, issue grants, renew, recover. No delete. |
| Authorization and Claim | Transaction condition checks | `dynamodb:ConditionCheckItem` | Matching event/grant/bucket prefixes | Validate prior state without changing checked item. |
| Remediation | `GetItem` grant/event/attempt | `dynamodb:GetItem` | `GRANT#*` and required event/attempt prefixes | Independently bind grant before S3. |
| Remediation | Transaction updates grant/attempt/event | `dynamodb:UpdateItem` | `GRANT#*`, `ATTEMPT#*`, `EVENT#*` | Consume grant and record remediation state/result. |
| Remediation | Transaction lock condition check | `dynamodb:ConditionCheckItem` | `BUCKET#*` | Confirm current generation/token before recording completion. |
| Verification | `GetItem` current event/attempt/grant/lock | `dynamodb:GetItem` | Required event, attempt, grant, bucket prefixes | Bind S3 observation to current owner and attempt. |
| Verification | Transaction puts evidence; updates event/attempt/lock | `dynamodb:PutItem`, `dynamodb:UpdateItem` | `EVIDENCE#*`, `EVENT#*`, `ATTEMPT#*`, `BUCKET#*` | Finalize `VERIFIED`, save evidence, release matching lock. |
| Verification | Transaction grant condition | `dynamodb:ConditionCheckItem` | `GRANT#*` | Confirm grant consumption and binding. |
| Orchestrator | None | **None** | None | Not a durable-state or authorization authority. |
| Step Functions execution role | None | **None** | None | Controls workflow invocation, not state writes. |
| Metrics Publisher | None | **None** | None | No state-store access is needed. |

**Implementation gate 1:** Validate `dynamodb:LeadingKeys` against actual transaction requests and every participating item. Use `ForAllValues:StringLike` with a `Null` guard; do not assume a transaction is authorized merely because its first item matches. Validate the exact underlying IAM item actions and key context. Key-prefix access does not enforce valid transitions; application conditions remain mandatory.

Single-table access is convenient but means roles with update access to a namespace can attempt updates to all items in that namespace. Multi-table separation can constrain grants/evidence by table ARN, but shared coordination writes may still create broad authority. Do not produce final IAM JSON until the final access pattern and authorization behavior are tested.

## 9. Bucket-lock lifecycle

```text
ABSENT
  └─ atomic event + bucket claim → HELD(generation N, owner token, expiry)

HELD
  ├─ conditional renewal → HELD(same generation, later expiry)
  ├─ remediation success → HELD(same owner; verification pending)
  ├─ successful verification transaction → RELEASED
  └─ expiry → TAKEOVER-ELIGIBLE (record remains present)

TAKEOVER-ELIGIBLE
  └─ conditional recovery transaction → HELD(generation N+1, new owner/token)
      └─ reconcile S3 before a new remediation grant/action
```

The lock spans remediation and verification. Expiry makes it eligible for takeover; it does not prove that the old worker stopped. A takeover increments generation. Every state mutation and release checks current token and generation.

**Implementation gate 3 — strict lease boundary:** `expiry > now` means live; `expiry < now` means takeover-eligible; `expiry == now` is neither. At equality, neither renewal nor takeover may succeed. All components must use the same comparisons, and injected-clock tests must exercise just-before, exact-equality, and just-after cases. Do not use DynamoDB TTL as a lease mechanism. TTL deletion is asynchronous, often taking days; see [DynamoDB TTL](https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/TTL.html).

## 10. Fencing and S3 safety

A fencing generation rejects stale database writes after takeover. It **cannot cancel an S3 API request already issued**.

The current fixed action sets all four bucket public-access-block flags to `true`. Repeating that desired-state write converges on the same configuration, making retries safe with respect to the desired state. Scope the worker to approved bucket ARNs, check expected bucket ownership where supported, validate the grant immediately before calling S3, and verify the result afterward. This does not prevent concurrent authorized administrators from changing the configuration.

Before introducing a non-idempotent remediation action, require an action-specific design: API idempotency token or conditional operation where available; otherwise stronger exclusion, reconciliation/compensation, and potentially manual approval. DynamoDB fencing alone is insufficient.

## 11. Retry and recovery semantics

- **Duplicate event:** Same key/digest returns durable current status; no parallel grant.
- **Same ID, changed payload:** Reject as integrity conflict.
- **Different events, same bucket:** One lock owner; others wait/retry or record contention.
- **Termination before external call:** After expiry, recover conditionally with a higher generation.
- **Termination during/after S3 call:** Outcome is uncertain; inspect S3 and safely reapply the fixed desired state if needed.
- **Renewal failure:** Stop new external work.
- **Verification retry:** New recorded verification attempt; stale evidence is not reused.
- **Remediation retry:** New attempt and grant under explicit policy; retain prior history.
- **Retention:** Keep replay tombstones and audit evidence for the approved horizon; TTL only afterward.
- **Transaction retry:** Bounded exponential backoff with jitter for conflicts/throttling; conditional failures are classified. Reuse the same transaction token only for identical request parameters within its 10-minute window. After an ambiguous result, inspect durable state before creating a new attempt.

## 12. Failure and recovery matrix

| Scenario | Durable state | Recovery | Retry safety / reconciliation | Expected final state |
|---|---|---|---|---|
| Duplicate EventBridge event | Existing event/digest unchanged | Strongly consistent read; return status | Safe; no second active grant | Existing status |
| Same event ID, altered payload | Original digest retained; conflict recorded | Reject and alert | Never treat as retry | Original state unchanged; conflict denied |
| Concurrent event claims | One transaction wins | Loser classifies durable state | Winner is unique | One claim |
| Concurrent bucket claims | One lock owner | Loser waits/retries or records contention | No parallel remediation | One owner |
| Lambda timeout | Last committed state remains | Step Functions recovery inspects state | Depends on phase and lease | Resume or new attempt |
| Step Functions retry | Existing attempt/grant remains | Re-enter idempotent task/claim | Same event does not create another claim | Existing attempt continues |
| Authorization crash | Transaction fully committed or not committed | Retry same token; inspect if ambiguous | Atomic; no partial grant/lock | One claim or none |
| Grant consumed before S3 call | Grant consumed; remediation in progress | Recover lease, reconcile, issue new attempt/grant if needed | S3 outcome cannot be inferred | Verified, retry, or recorded failure |
| S3 succeeds, DynamoDB update fails | State may remain in progress | Read S3; write outcome under current generation | Fixed desired-state write is safe to repeat | Remediated then verified, or failure |
| Lease expires during S3 request | Lock expired; call outcome uncertain | Take over conditionally and reconcile | Fencing cannot cancel request | Desired state verified or retried |
| Stale worker resumes | New token/generation stored | Reject stale writes and release | Prior issued S3 request remains possible | New owner state preserved |
| Transaction conflict | No transaction items committed | Bounded backoff with jitter | Retry identical request; classify conditional failures separately | Complete transaction or no change |
| Verification timeout | No successful evidence/finalization | Retry under same live lock or recover | No `VERIFIED` without success | Verified only after matching evidence |
| Verification mismatch | Mismatch recorded; no `VERIFIED` | Retry if transient; terminal `UNVERIFIED` otherwise | Never finalize success | `UNVERIFIED` or retrying |
| Lock release failure | Lock remains held unless atomic verified transaction committed | Retry same transaction or terminal cleanup | Never release using stale owner | Verified and released, or retained for recovery |

## 13. Security test matrix

These are implementation tests to add; they have not been run.

| Transaction/transition | Positive test | Negative test | Concurrency test | Failure injection | Expected result |
|---|---|---|---|---|---|
| Initial claim | Valid event creates event, lock, attempt, grant | Invalid account/rule/resource/bucket denied | Two claimants race | Timeout after submission | Exactly one complete claim or none |
| Duplicate/digest | Same digest returns existing state | Same identity, changed digest rejected | Simultaneous duplicate deliveries | Read timeout after claim conflict | No second grant; original retained |
| Lock acquisition | Absent/expired lock acquired | Live lock rejected | Two events for one bucket | Transaction conflict | One owner/generation |
| Grant creation | Exact binding created | Wrong action/resource/execution/expiry | Two issuers race | Grant-put conflict | One usable grant |
| Grant consumption | Current grant consumed | Stale, consumed, expired, or mismatched grant | Two workers consume same grant | Ambiguous transaction result | At most one consumption; no S3 call without committed consumption |
| Lease renewal | Current owner renews before expiry | Expired or wrong token denied | Renewal races takeover | Transaction conflict | Both lease records renew or neither |
| Takeover/fencing | Expired lease moves to N+1 | Live lease/stale generation denied | Two takeover attempts race | Ambiguous takeover response | One new owner; old generation rejected |
| Remediation completion | Current owner records success | Stale owner denied | Completion races takeover | DB failure after S3 success | Reconcile; no stale write |
| Evidence/`VERIFIED` | Matching evidence finalizes and releases | Missing/mismatched/stale evidence denied | Two verifiers race | Failure during transaction | Evidence, status, release all-or-none |
| Lock release | Current terminal owner releases | Old token/generation denied | Release races takeover | Release response lost | Current lock remains authoritative |
| Lease boundary | Just-before expiry renews | Equality and after-expiry cases rejected as specified | Renewal/takeover at boundary | Injected clock skew | At most one outcome, no split ownership |
| Stale generation | Current generation succeeds | Old generation cannot update/release | Old/current workers race | Old worker resumes after takeover | Only current generation changes durable state |

## 14. Implementation security gates and open decisions

These gates remain mandatory before implementation approval:

1. **Validate `dynamodb:LeadingKeys` against actual transaction requests and every participating item.** Confirm each underlying item IAM action, namespace condition, and transaction behavior. Do not assume that checking only one transaction item is sufficient.
2. **Protect Verification Lambda as the trusted component authorized to write `VERIFIED` and release the bucket lock.** Restrict invocation, role assumption, code/deployment changes, and its DynamoDB write scope. Orchestrator must have no path to write `VERIFIED`.
3. **Enforce and test strict lease-expiry boundaries:** expiry greater than now is live; expiry less than now is takeover-eligible; equality is neither.

Additional decisions:

- Exact EventBridge rule and Step Functions start trust configuration.
- Source and governance process for approved bucket ARN mappings.
- Event replay window and tombstone retention duration.
- Lease duration, renewal cadence, task maximum, SDK timeouts, and clock-skew allowance.
- Whether grants are durable records only or also carry a cryptographic signature.
- Handling and retry limits for uncertain S3 outcomes.
- Durable audit destination, retention, and tamper-resistance requirements.
- Who performs terminal-failure cleanup and conditional lock release.
- Whether multi-table separation is required for stronger role boundaries.
- Whether a separate finalizer is justified despite adding a component beyond the approved architecture.

## 15. Implementation dependencies

The existing fixtures lack fields required by the proposed authorization model. Future implementation and tests will need complete original EventBridge envelopes, account/region/rule/bucket configuration, Step Functions execution context, deterministic clock injection, grant lifecycle, cross-process coordination, and failure-injection coverage. These are dependencies, not existing capabilities.

No final IAM JSON is part of this design. Derive and validate permissions only after the data layout and exact API access patterns are implemented and tested.
