# Phase 2A.5 — Architecture Owner Decision Record (ADR)

> **Status:** Approved as Architecture Design Decisions (Documentation Reconciliation Only).  
> **Implementation & Operational Status:** **NOT IMPLEMENTED**, **NOT production-ready**, **`DRY_RUN`-only**, **`LIVE` remediation disabled**.  
> **Authorization Boundary:** This record does **not** authorize IAM policy implementation, Terraform changes, AWS deployment, or `LIVE` remediation.

---

## ADR-2A5-001 — `T1` Transaction Contract (Six-Action Baseline)

- **Decision:** Retain the existing **six-action `T1`** transaction (`EVENT/STATE`, `EVENT_IDEM/INTAKE`, `PROPOSAL/STATE`, `RESERVATION/LOCK`, `AUDIT/OUTBOX`, `EXEC_ID#<execution_id>/RESERVE`) as defined in [DDB-01A §4.8](DDB-01A-durable-state-transactional-persistence-design.md).
- **Explicit Rejection:** Do **not** add `ATTEST_NONCE#<jti>/CONSUMED` to `T1`. The seven-action `T1` proposal remains **rejected** for the current implementation baseline.
- **Change Control:** Any future addition of a seventh `T1` action requires a new explicit architecture-owner decision.

---

## ADR-2A5-002 — Attestation TTL

- **Decision:** Set the initial attestation TTL to **120 seconds** (`exp = iat + 120`).
- **Provisional Status:** This value is a **design baseline subject to latency validation** and must **not** be described as production-validated.
- **Expiry & Refresh Semantics:**
  - Expired attestations (`now_lower >= exp` or overlapping clock uncertainty) **must fail closed**.
  - When an attestation expires before `T1` commits, attestation refresh must preserve the original `workflow_execution_arn` (and original `proposal_id` / `execution_id` identity pair where a proposal has already been established).

---

## ADR-2A5-003 — Clock Uncertainty

- **Decision:** Establish a provisional clock uncertainty target (`epsilon`) of **1 second**.
- **Provisional Status:** This `1`-second target is **not** an established operational guarantee.
- **Fail-Closed & Boundary Semantics:**
  - The system **must fail closed** if clock health or the permitted uncertainty bound cannot be established.
  - Preserve the existing `[now_lower, now_upper]` expiry predicates (`now_upper < deadline` for active claims/attestations; `now_lower >= deadline` for expiry; fail closed on uncertainty overlap `now_lower < deadline <= now_upper`).

---

## ADR-2A5-004 — Step Functions Execution Role Trust Boundary

- **Decision:** Accept the dedicated Step Functions execution role (`<SFN_EXEC_ROLE_ARN>`) as a **Tier-0 Trusted Computing Base (TCB)** for workflow orchestration.
- **Explicit Residual Risk:**
  - If `<SFN_EXEC_ROLE_ARN>` is compromised, a rogue execution (`Execution A`) can invoke the Attestation Signer with the ARN of another concurrently `RUNNING` execution (`Execution B`).
  - Event-level serialization (`T0`/`T1` on `EVENT` and `EVENT_IDEM`) prevents duplicate proposal creation for the same event, **but does not guarantee that the legitimate execution wins the race**.
  - No per-execution isolation is claimed against compromise of the Tier-0 Step Functions execution role.

---

## Preserved Architecture Invariants

- **Option D Identity Model:** `workflow_execution_arn` (retained across replacement proposals), CSPRNG UUIDv4 `execution_id` (unique per remediation attempt), and permanent `EXEC_ID#<execution_id>/RESERVE` uniqueness remain unchanged.
- **Phase 7G.4 / 7G.6 Contracts:** All approved transaction counts (`T1=6`, `T3/T3F=9/8`, `T6=11`, `T5=4`, `T8E=11/14`, `T8N=10/13`, `T12-P=4/5`, `T12-A=7`, `T11Q=10/11/12`, `T12-RQ=8/9/10`, `T8N-Q=10/13`), physical keys, recovery predicates, and RFC 8785 JCS framing remain unchanged.
- **Separate Authorizations Required:** Implementing IAM policies, authoring Terraform, deploying AWS infrastructure, and enabling `LIVE` remediation each require separate explicit authorization.
