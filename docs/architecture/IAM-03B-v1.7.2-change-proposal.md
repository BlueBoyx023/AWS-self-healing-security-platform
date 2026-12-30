# IAM-03B v1.7.2 — Normative Change Proposal (Policy B: Sticky Finalized Rejection & Release-Key Trust)

**Project:** AWS Self-Healing Security Platform  
**Status:** **Policy B & B1 Approved (Design Decision Only) — NOT IMPLEMENTED / DRY_RUN-Only**  
**Baseline:** [IAM-03B v1.7.1](IAM-03B-v1.7.1.md), [DDB-01A Durable State Design](DDB-01A-durable-state-transactional-persistence-design.md)  
**Execution Mode:** `DRY_RUN` only (`LIVE` S3 execution remains disabled)

> [!IMPORTANT]
> This document records **approved design decisions (B1 and B8/Policy B)** only. It does not replace `IAM-03B-v1.7.1.md`, does not mark `DDB-01A` implementation-ready, and does not authorize code, Terraform, IAM, or AWS changes.

---

## 1. Executive Summary

Under `IAM-03B-v1.7.1.md`, `T5` (3 actions), `T11-V3` (5 actions), and `T12-R-V3` (5 actions) do not condition-check `AuditKeyTrustControl`, creating a TOCTOU race with `TQ` key quarantine. This proposal adopts **Policy B (Finalized Rejection Remains Authoritative)**:

1. **`T5` (3 → 4 actions):** Adds `ConditionCheck AuditKeyTrustControl` for the `T4` decision receipt's signing key (`signing_key_id`, `signing_key_version`) so `TQ` atomically blocks `T5` before `REJECTED` is committed.
2. **`T11-V3` (retained at 5 actions):** A `T5`-finalized `REJECTED` decision remains authoritative even if its decision signing key is quarantined *after* `T5` commits.
3. **`T12-R-V3` (5 → 6 actions):** Adds `ConditionCheck AuditKeyTrustControl` for the `T11-V3` release receipt's signing key (`rel_signing_key_id`, `rel_signing_key_version`) before transitioning `Reservation` to `RELEASED`.
4. **Permanent Hold (`R13`-style):** If `TQ` quarantines the release signing key while `Reservation` is `RELEASE_AUDIT_PENDING`, `T12-R-V3` fails closed and the `Reservation` remains permanently held pending incident escalation and a future separately reviewed recovery contract.
5. **Approved `T4` `event_type` (B1):** Normative literal registered as `ProposalRejectionIntentReserved`.

---

## 2. Exact Normative Transaction Definitions

All transactions use `TransactWriteItems` with `ClientRequestToken` = first 32 lowercase hex chars of `H("iam03b-txn-v1", variant_id, operation_id, txn_payload_digest, canonical_expected_version_map)`, where `txn_payload_digest` is the canonical transaction payload digest (distinct from `T4` `AuditReceipt.payload_digest` `rej_pd` and `T11-V3` `release_payload_digest` `rpd`). No two actions in a transaction target the same `(PK, SK)`.

**Explicit Proposal/Decision Version Variables:**
- `PV_pre`, `DV_pre`: `state_version` of `Proposal` and `Decision` in `REJECTION_AUDIT_PENDING` prior to `T5`.
- `PV_rej = PV_pre + 1`, `DV_rej = DV_pre + 1`: finalized `state_version` of `Proposal` and `Decision` in `REJECTED` after `T5` commits, required by `T11-V3` and `T12-R-V3`.

### 2.1 `T5` — Rejection Finalization (4 Distinct Actions)

- **`finalization_id`:** `hex(H("rejection-finalize-v1", proposal_id, decision_id, decision_audit_id, decimal(PV_pre), decimal(DV_pre)))`
- **`canonical_expected_version_map`:** `{"AUDIT_KEY_TRUST":<TKV_DEC>,"DECISION":<DV_pre>,"PROPOSAL":<PV_pre>}`

| # | Op | Physical `(PK, SK)` | `ConditionExpression` / `UpdateExpression` | Pre → Post State & Version |
|---|---|---|---|---|
| 1 | `Update` | `PROPOSAL#<pid> / STATE` | **Cond:** `#st = :rej_pend AND #sv = :pv_pre AND #pid = :pid AND #intent_id = :did AND #blk_gen = :gen AND #ctx = :ctx_d AND #ddl = :ddl`<br>**Upd:** `SET #st = :rej, #sv = #sv + :one, #fid = :fid, #rrid = :dec_aid, #rrd = :rej_rcpt_d` | `REJECTION_AUDIT_PENDING` (`PV_pre`) → `REJECTED` (`PV_rej = PV_pre + 1`) |
| 2 | `Update` | `DECISION#<did> / STATE` | **Cond:** `#st = :rej_pend AND #sv = :dv_pre AND #dec = :rdec AND #did = :did AND #pid = :pid AND #gen = :gen AND #ctx = :ctx_d AND #sub = :sub`<br>**Upd:** `SET #st = :rej, #sv = #sv + :one, #fid = :fid, #rrid = :dec_aid, #rrd = :rej_rcpt_d` | `REJECTION_AUDIT_PENDING` (`DV_pre`) → `REJECTED` (`DV_rej = DV_pre + 1`) |
| 3 | `ConditionCheck` | `AUDIT_RECEIPT#<dec_aid> / VERIFIED` | `#st = :ver AND #sch = :sch AND #aid = :dec_aid AND #et = :rej_et AND #oid = :did AND #pd = :rej_pd AND #md = :md AND #rcptd = :rej_rcpt_d AND #sigd = :sig_d AND #skid = :skid AND #skv = :skv AND #salg = :salg AND #vp = :vp AND #vid = :vid AND #vver = :vver AND #vres = :ver AND #sa = :sa AND #sr = :sr AND #sid = :sid AND #sok = :sok AND #srv = :srv AND #sat = :sat AND #did = :did AND #pid = :pid AND #gen = :gen AND #ctx = :ctx_d AND #sub = :sub` | `VERIFIED` (unchanged) |
| 4 | `ConditionCheck` | `TRUST#AUDIT_KEY#<skid>#<skv> / CONTROL` | `#st = :active AND #sv = :tkv_dec` | `ACTIVE` (`TKV_DEC`, unchanged) |

- **Per-Action `ExpressionAttributeNames` and `ExpressionAttributeValues` (no cross-action alias reuse across distinct physical attributes):**
  - **A1 (`PROPOSAL#<pid> / STATE`):**
    - `ExpressionAttributeNames`: `{"#st":"status","#sv":"state_version","#pid":"proposal_id","#intent_id":"decision_intent_id","#blk_gen":"bucket_lock_generation","#ctx":"context_digest","#ddl":"decision_deadline","#fid":"finalization_id","#rrid":"rejection_receipt_id","#rrd":"rejection_receipt_digest"}`
    - `ExpressionAttributeValues`: `{":rej_pend":{"S":"REJECTION_AUDIT_PENDING"},":rej":{"S":"REJECTED"},":pv_pre":{"N":"<PV_pre>"},":one":{"N":"1"},":pid":{"S":"<pid>"},":did":{"S":"<did>"},":gen":{"N":"<gen>"},":ctx_d":{"S":"<ctx_d>"},":ddl":{"N":"<decision_deadline>"},":fid":{"S":"<fid>"},":dec_aid":{"S":"<dec_aid>"},":rej_rcpt_d":{"S":"<rej_rcpt_d>"}}`
  - **A2 (`DECISION#<did> / STATE`):**
    - `ExpressionAttributeNames`: `{"#st":"status","#sv":"state_version","#dec":"decision","#did":"decision_id","#pid":"proposal_id","#gen":"generation","#ctx":"context_digest","#sub":"authenticated_subject_ref","#fid":"finalization_id","#rrid":"rejection_receipt_id","#rrd":"rejection_receipt_digest"}`
    - `ExpressionAttributeValues`: `{":rej_pend":{"S":"REJECTION_AUDIT_PENDING"},":rej":{"S":"REJECTED"},":rdec":{"S":"REJECT"},":dv_pre":{"N":"<DV_pre>"},":one":{"N":"1"},":did":{"S":"<did>"},":pid":{"S":"<pid>"},":gen":{"N":"<gen>"},":ctx_d":{"S":"<ctx_d>"},":sub":{"S":"<sub_ref>"},":fid":{"S":"<fid>"},":dec_aid":{"S":"<dec_aid>"},":rej_rcpt_d":{"S":"<rej_rcpt_d>"}}`
  - **A3 (`AUDIT_RECEIPT#<dec_aid> / VERIFIED`):**
    - `ExpressionAttributeNames`: `{"#st":"status","#sch":"schema","#aid":"audit_id","#et":"event_type","#oid":"object_id","#pd":"payload_digest","#md":"manifest_digest","#rcptd":"receipt_digest","#sigd":"signature_digest","#skid":"signing_key_id","#skv":"signing_key_version","#salg":"signature_algorithm","#vp":"verification_profile","#vid":"verifier_id","#vver":"verifier_version","#vres":"verification_result","#sa":"sink_account","#sr":"sink_region","#sid":"sink_id","#sok":"sink_object_key","#srv":"sink_record_version","#sat":"sink_acceptance_time","#did":"decision_id","#pid":"proposal_id","#gen":"generation","#ctx":"context_digest","#sub":"authenticated_subject_ref"}`
    - `ExpressionAttributeValues`: `{":ver":{"S":"VERIFIED"},":sch":{"S":"iam03b-audit-receipt-v1"},":dec_aid":{"S":"<dec_aid>"},":rej_et":{"S":"ProposalRejectionIntentReserved"},":did":{"S":"<did>"},":rej_pd":{"S":"<rej_pd>"},":md":{"S":"<md>"},":rej_rcpt_d":{"S":"<rej_rcpt_d>"},":sig_d":{"S":"<sig_d>"},":skid":{"S":"<skid>"},":skv":{"S":"<skv>"},":salg":{"S":"<salg>"},":vp":{"S":"SIGNED_MANIFEST_V1"},":vid":{"S":"<vid>"},":vver":{"S":"<vver>"},":sa":{"S":"<sa>"},":sr":{"S":"<sr>"},":sid":{"S":"<sid>"},":sok":{"S":"<sok>"},":srv":{"S":"<srv>"},":sat":{"S":"<sat>"},":pid":{"S":"<pid>"},":gen":{"N":"<gen>"},":ctx_d":{"S":"<ctx_d>"},":sub":{"S":"<sub_ref>"}}`
  - **A4 (`TRUST#AUDIT_KEY#<skid>#<skv> / CONTROL`):**
    - `ExpressionAttributeNames`: `{"#st":"status","#sv":"state_version"}`
    - `ExpressionAttributeValues`: `{":active":{"S":"ACTIVE"},":tkv_dec":{"N":"<TKV_DEC>"}}`
- **Audit dependencies:** `T4` `AuditReceipt` (`SIGNED_MANIFEST_V1`); no `T5` `AuditOutbox`.

### 2.2 `T11-V3` — Rejection Reservation Release Intent (5 Distinct Actions — Unchanged Count)

- **Authoritative baseline reference:** Retains the unchanged 5-action contract defined in `docs/architecture/IAM-03B-v1.7.1.md` §8 (lines 569, 571, 575–577). This proposal does **not** alter `T11-V3`'s action count or invent new expressions beyond those authoritative requirements.
- **`release_id`:** `hex(H("reservation-release-v1", resource_key, pid, decimal(gen), own_h, ctx_d, dec_aid, rej_pd))`
- **`release_audit_id`:** `hex(H("iam03b-audit-v1", "ReservationReleaseRequested", release_id, decimal(rv + 1), release_payload_digest))`
- **Actions (unchanged 5 actions):**
  1. `Update` `RESERVATION#<resource_key>/LOCK`: `HELD` (`RV`) → `RELEASE_AUDIT_PENDING` (`RV + 1`), recording `release_id`, `release_audit_id`, and `release_payload_digest`.
  2. `ConditionCheck` `PROPOSAL#<pid>/STATE`: verifies `Proposal` is already in finalized `REJECTED` state at finalized `state_version` (`PV_rej = PV_pre + 1`) and matching `proposal_id`, `decision_intent_id`, `bucket_lock_generation`, and `context_digest`.
  3. `ConditionCheck` `DECISION#<did>/STATE`: verifies `Decision` is already in finalized `REJECTED` state (`decision = "REJECT"`) at finalized `state_version` (`DV_rej = DV_pre + 1`) and matching `decision_id`, `proposal_id`, `generation`, and `context_digest`.
  4. `ConditionCheck` `AUDIT_RECEIPT#<dec_aid>/VERIFIED`: verifies the `T4` rejection `AuditReceipt` is `VERIFIED` with `event_type = "ProposalRejectionIntentReserved"` and matching `payload_digest`, `proposal_id`, `decision_id`, `generation`, and `context_digest`.
  5. `Put` `AUDIT#<release_audit_id>/OUTBOX`: conditional `attribute_not_exists(PK)` with `delivery_state = "PENDING"` for `ReservationReleaseRequested`.
- **Policy B dependency:** `T11-V3` relies on `Proposal` (`REJECTED`, `PV_rej`), `Decision` (`REJECTED`, `DV_rej`), and the `T4` `AuditReceipt` (`VERIFIED`) already finalized by `T5`. It does **not** check `AuditKeyTrustControl`; a `T5`-finalized `REJECTED` decision remains authoritative even if the decision signing key is subsequently quarantined.

### 2.3 `T12-R-V3` — Rejection Reservation Release Finalization (6 Distinct Actions)

- **`finalization_id`:** `hex(H("release-finalize-v1", release_id, release_audit_id, decimal(rv_pend)))`
- **`canonical_expected_version_map`:** `{"AUDIT_KEY_TRUST":<TKV_REL>,"DECISION":<DV_rej>,"PROPOSAL":<PV_rej>,"RESERVATION":<RV_pend>}`

| # | Op | Physical `(PK, SK)` | `ConditionExpression` / `UpdateExpression` | Pre → Post State & Version |
|---|---|---|---|---|
| 1 | `Update` | `RESERVATION#<resource_key> / LOCK` | **Cond:** `#st = :rel_pend AND #sv = :rv_pend AND #rid = :rid AND #raid = :raid AND #rpd = :rpd AND #pid = :pid AND #gen = :gen AND #own = :own_h AND #ctx = :ctx_d`<br>**Upd:** `SET #st = :released, #sv = #sv + :one, #rrid = :raid, #rrd = :rel_rcpt_d, #fid = :fid` | `RELEASE_AUDIT_PENDING` (`RV_pend`) → `RELEASED` (`RV_pend + 1`; `gen` unchanged) |
| 2 | `ConditionCheck` | `AUDIT_RECEIPT#<raid> / VERIFIED` | `#st = :ver AND #aid = :raid AND #et = :rel_et AND #pd = :rpd AND #rcptd = :rel_rcpt_d AND #oid = :rid AND #vp = :vp AND #skid = :rel_skid AND #skv = :rel_skv AND #srv = :srv_rel AND #pid = :pid AND #gen = :gen AND #ctx = :ctx_d` | `VERIFIED` (unchanged) |
| 3 | `ConditionCheck` | `PROPOSAL#<pid> / STATE` | `#st = :rej AND #sv = :pv_rej AND #intent_id = :did AND #blk_gen = :gen AND #ctx = :ctx_d AND #rrid = :dec_aid AND #rrd = :rej_rcpt_d` | `REJECTED` (`PV_rej`, unchanged) |
| 4 | `ConditionCheck` | `DECISION#<did> / STATE` | `#st = :rej AND #sv = :dv_rej AND #dec = :rdec AND #pid = :pid AND #gen = :gen AND #ctx = :ctx_d AND #rrid = :dec_aid AND #rrd = :rej_rcpt_d` | `REJECTED` (`DV_rej`, unchanged) |
| 5 | `ConditionCheck` | `AUDIT_RECEIPT#<dec_aid> / VERIFIED` | `#st = :ver AND #aid = :dec_aid AND #et = :rej_et AND #pd = :rej_pd AND #rcptd = :rej_rcpt_d AND #srv = :srv_dec AND #pid = :pid AND #gen = :gen AND #ctx = :ctx_d` | `VERIFIED` (unchanged) |
| 6 | `ConditionCheck` | `TRUST#AUDIT_KEY#<rel_skid>#<rel_skv> / CONTROL` | `#st = :active AND #sv = :tkv_rel` | `ACTIVE` (`TKV_REL`, unchanged) |

- **Per-Action `ExpressionAttributeNames` and `ExpressionAttributeValues` (no cross-action alias reuse across distinct physical attributes):**
  - **A1 (`RESERVATION#<resource_key> / LOCK`):**
    - `ExpressionAttributeNames`: `{"#st":"status","#sv":"state_version","#rid":"release_id","#raid":"release_audit_id","#rpd":"release_payload_digest","#pid":"proposal_id","#gen":"generation","#own":"owner_token_hash","#ctx":"context_digest","#rrid":"release_receipt_id","#rrd":"release_receipt_digest","#fid":"finalization_id"}`
    - `ExpressionAttributeValues`: `{":rel_pend":{"S":"RELEASE_AUDIT_PENDING"},":released":{"S":"RELEASED"},":rv_pend":{"N":"<RV_pend>"},":one":{"N":"1"},":rid":{"S":"<rid>"},":raid":{"S":"<raid>"},":rpd":{"S":"<rpd>"},":pid":{"S":"<pid>"},":gen":{"N":"<gen>"},":own_h":{"S":"<own_h>"},":ctx_d":{"S":"<ctx_d>"},":rel_rcpt_d":{"S":"<rel_rcpt_d>"},":fid":{"S":"<fid>"}}`
  - **A2 (`AUDIT_RECEIPT#<raid> / VERIFIED`):**
    - `ExpressionAttributeNames`: `{"#st":"status","#aid":"audit_id","#et":"event_type","#pd":"payload_digest","#rcptd":"receipt_digest","#oid":"object_id","#vp":"verification_profile","#skid":"signing_key_id","#skv":"signing_key_version","#srv":"sink_record_version","#pid":"proposal_id","#gen":"generation","#ctx":"context_digest"}`
    - `ExpressionAttributeValues`: `{":ver":{"S":"VERIFIED"},":raid":{"S":"<raid>"},":rel_et":{"S":"ReservationReleaseRequested"},":rpd":{"S":"<rpd>"},":rel_rcpt_d":{"S":"<rel_rcpt_d>"},":rid":{"S":"<rid>"},":vp":{"S":"SIGNED_MANIFEST_V1"},":rel_skid":{"S":"<rel_skid>"},":rel_skv":{"S":"<rel_skv>"},":srv_rel":{"S":"<srv_rel>"},":pid":{"S":"<pid>"},":gen":{"N":"<gen>"},":ctx_d":{"S":"<ctx_d>"}}`
  - **A3 (`PROPOSAL#<pid> / STATE`):**
    - `ExpressionAttributeNames`: `{"#st":"status","#sv":"state_version","#intent_id":"decision_intent_id","#blk_gen":"bucket_lock_generation","#ctx":"context_digest","#rrid":"rejection_receipt_id","#rrd":"rejection_receipt_digest"}`
    - `ExpressionAttributeValues`: `{":rej":{"S":"REJECTED"},":pv_rej":{"N":"<PV_rej>"},":did":{"S":"<did>"},":gen":{"N":"<gen>"},":ctx_d":{"S":"<ctx_d>"},":dec_aid":{"S":"<dec_aid>"},":rej_rcpt_d":{"S":"<rej_rcpt_d>"}}`
  - **A4 (`DECISION#<did> / STATE`):**
    - `ExpressionAttributeNames`: `{"#st":"status","#sv":"state_version","#dec":"decision","#pid":"proposal_id","#gen":"generation","#ctx":"context_digest","#rrid":"rejection_receipt_id","#rrd":"rejection_receipt_digest"}`
    - `ExpressionAttributeValues`: `{":rej":{"S":"REJECTED"},":dv_rej":{"N":"<DV_rej>"},":rdec":{"S":"REJECT"},":pid":{"S":"<pid>"},":gen":{"N":"<gen>"},":ctx_d":{"S":"<ctx_d>"},":dec_aid":{"S":"<dec_aid>"},":rej_rcpt_d":{"S":"<rej_rcpt_d>"}}`
  - **A5 (`AUDIT_RECEIPT#<dec_aid> / VERIFIED`):**
    - `ExpressionAttributeNames`: `{"#st":"status","#aid":"audit_id","#et":"event_type","#pd":"payload_digest","#rcptd":"receipt_digest","#srv":"sink_record_version","#pid":"proposal_id","#gen":"generation","#ctx":"context_digest"}`
    - `ExpressionAttributeValues`: `{":ver":{"S":"VERIFIED"},":dec_aid":{"S":"<dec_aid>"},":rej_et":{"S":"ProposalRejectionIntentReserved"},":rej_pd":{"S":"<rej_pd>"},":rej_rcpt_d":{"S":"<rej_rcpt_d>"},":srv_dec":{"S":"<srv_dec>"},":pid":{"S":"<pid>"},":gen":{"N":"<gen>"},":ctx_d":{"S":"<ctx_d>"}}`
  - **A6 (`TRUST#AUDIT_KEY#<rel_skid>#<rel_skv> / CONTROL`):**
    - `ExpressionAttributeNames`: `{"#st":"status","#sv":"state_version"}`
    - `ExpressionAttributeValues`: `{":active":{"S":"ACTIVE"},":tkv_rel":{"N":"<TKV_REL>"}}`

### 2.4 Canonicalization & Deterministic Test Vectors

- **`canonical_expected_version_map` serialization:** Serialized using `IdempotencyStore._jcs_canonicalize` (recursive UTF-16BE key sorting, `separators=(",", ":")`, base-10 integer formatting, UTF-8 encoding) without claiming unverified full RFC 8785 compliance.
- **`H(domain, fields...)` byte framing:** `SHA-256(domain_ascii || 0x00 || uint64_be(len(f1)) || f1 || ... || uint64_be(len(fn)) || fn)`, where each `fi` is UTF-8 encoded.

#### Vector 1 — `T5` (`variant_id = "T5"`)
- **Pre-`T5` / Post-`T5` version inputs:** `PV_pre = 2`, `DV_pre = 2` (`PV_rej = 3`, `DV_rej = 3`), `TKV_DEC = 1`.
- **Operation-ID inputs:** `proposal_id = "prop-2026-0001"`, `decision_id = "dec-2026-0001"`, `decision_audit_id = "audit-rej-2026-0001"`, `decimal(PV_pre) = "2"`, `decimal(DV_pre) = "2"`.
- **Derived `operation_id` (`finalization_id`):** `f8de9d86547d23efb73f19fed80f5ca35d2f54e4346ad9a46cc3d386568eb24c`
- **Transaction `txn_payload_digest`:** `aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa` (`"a" * 64`; distinct from `T4` `AuditReceipt.payload_digest` `rej_pd`).
- **Canonical expected-version map:** `{"AUDIT_KEY_TRUST":1,"DECISION":2,"PROPOSAL":2}`
- **Ordered `H("iam03b-txn-v1", ...)` byte framing:**
  - `domain_ascii || 0x00`: `"iam03b-txn-v1"` (13 bytes) + `0x00` (1 byte)
  - Field 1 (`variant_id`, 2 bytes): `0x0000000000000002` || `"T5"`
  - Field 2 (`operation_id`, 64 bytes): `0x0000000000000040` || `"f8de9d86547d23efb73f19fed80f5ca35d2f54e4346ad9a46cc3d386568eb24c"`
  - Field 3 (`txn_payload_digest`, 64 bytes): `0x0000000000000040` || `"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"`
  - Field 4 (`canonical_expected_version_map`, 47 bytes): `0x000000000000002f` || `'{"AUDIT_KEY_TRUST":1,"DECISION":2,"PROPOSAL":2}'`
- **Full SHA-256 digest:** `c58774ee57b9ca7827003e5ac9acb2e77a46bdab01c8982a84bde3d06a08ecb4`
- **`ClientRequestToken` (first 32 lowercase hex chars):** `c58774ee57b9ca7827003e5ac9acb2e7`

#### Vector 2 — `T12-R-V3` (`variant_id = "T12-R-V3"`)
- **Finalized version inputs:** `PV_rej = 3`, `DV_rej = 3` (post-`T5`), `RV_pend = 3`, `TKV_REL = 1`.
- **Operation-ID inputs:** `release_id = "rel-2026-0001"`, `release_audit_id = "audit-rel-2026-0001"`, `decimal(RV_pend) = "3"`.
- **Derived `operation_id` (`finalization_id`):** `aee1f66d046d9179e76f0855b4415643284b7c346d832c4702cdaa5c40b2efee`
- **Transaction `txn_payload_digest`:** `bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb` (`"b" * 64`; distinct from `T11-V3` `release_payload_digest` `rpd` and `T4` `rej_pd`).
- **Canonical expected-version map:** `{"AUDIT_KEY_TRUST":1,"DECISION":3,"PROPOSAL":3,"RESERVATION":3}`
- **Ordered `H("iam03b-txn-v1", ...)` byte framing:**
  - `domain_ascii || 0x00`: `"iam03b-txn-v1"` (13 bytes) + `0x00` (1 byte)
  - Field 1 (`variant_id`, 8 bytes): `0x0000000000000008` || `"T12-R-V3"`
  - Field 2 (`operation_id`, 64 bytes): `0x0000000000000040` || `"aee1f66d046d9179e76f0855b4415643284b7c346d832c4702cdaa5c40b2efee"`
  - Field 3 (`txn_payload_digest`, 64 bytes): `0x0000000000000040` || `"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"`
  - Field 4 (`canonical_expected_version_map`, 63 bytes): `0x000000000000003f` || `'{"AUDIT_KEY_TRUST":1,"DECISION":3,"PROPOSAL":3,"RESERVATION":3}'`
- **Full SHA-256 digest:** `f263626a6e53ecaf9da5ecee7978c658a9836cc8e158bb4d3f9f6658acf76b1f`
- **`ClientRequestToken` (first 32 lowercase hex chars):** `f263626a6e53ecaf9da5ecee7978c658`

### 2.5 `T8E` — Authorized Early Recovery and Takeover (`11 / 14` Actions — Approved Phase 3A & 7G.4-R2 Design Decisions)

- **Scope & Baseline Reconciliation:** Incorporates the approved Phase 3A and Phase 7G.4-R2 design decisions into the proposed `v1.7.2` / `DDB-01A` §4.3 contract (**NOT IMPLEMENTED / `DRY_RUN`-Only**):
  1. **Option D Execution identity:** `Proposal` persists immutable top-level `workflow_execution_arn` (retained from trusted orchestration context) and a new UUIDv4 `execution_id` (issued by `ProposalAuthorizationProvider`), both bound inside RFC 8785 JCS `ProposalContext` / `context_digest`. `T8E` adds `Put EXEC_ID#<new_execution_id>/RESERVE` (`attribute_not_exists(PK)`, `+1` action).
  2. **Alt 1 on `PENDING_APPROVAL` (**11 actions**):** `Proposal` A2 checks `status = "PENDING_APPROVAL"` and `attribute_not_exists(decision_intent_id)`, omitting `Grant`/`Execution` absence checks A4/A5 (`-2` vs. `v1.7.1`'s 11 actions) and adding `AuditKeyTrustControl` (`+1`) + `EXEC_ID` (`+1`).
  3. **Decision-present paths (`APPROVAL_AUDIT_PENDING`, `REJECTION_AUDIT_PENDING` — **14 actions**):** Retain A4 (`GRANT#<grant_id>/STATE`) and A5 (`EXECUTION#<old_execution_id>/STATE`), plus `A6-Trust` (`+1`) and `EXEC_ID#<new_execution_id>/RESERVE` (`+1`).
  4. **A6-Trust (`+1` action on all paths):** Adds atomic `ConditionCheck TRUST#AUDIT_KEY#<rec_skid>#<rec_skv>/CONTROL` (`status = "ACTIVE"`, `state_version = :tkv_rec`) for the `RecoveryAuthorized` receipt signing key.
  5. **Approved A12 literal:** New-proposal `AuditOutbox` `event_type` is `"ProposalCreated"`.

### 2.6 `T8N` — Normal Reacquisition After Terminal Release (`10 / 13` Actions — Approved Phase 4A & 7G.4-R2 Design Decisions)

- **Scope & Baseline Reconciliation:** Incorporates the approved Phase 4A and Phase 7G.4-R2 design decisions into the proposed `v1.7.2` / `DDB-01A` §4.4 contract (**NOT IMPLEMENTED / `DRY_RUN`-Only**):
  1. **`V1` (Decision-absent) Alt 1 (**10 actions**):** `Proposal` A4 checks `status = "EXPIRED"` and `attribute_not_exists(decision_intent_id)`, omitting `Grant`/`Execution` absence checks (`-2` vs. `v1.7.1`'s 10 actions), plus `A2-Trust` (`+1`) and `EXEC_ID#<new_execution_id>/RESERVE` (`+1`).
  2. **`V2`–`V6` (Decision-present) — **13 actions** each:** Retain `Grant` (A6) and `Execution` (A7) checks (`v1.7.1`'s 11 actions + `A2-Trust` + `EXEC_ID#<new_execution_id>/RESERVE`).
  3. **Deterministic `new_proposal_id` & Option D:** `hex(H("reacquisition-proposal-v1", scoped_event_key, decimal(next_proposal_sequence), current_attempt_id, new_context_digest))` (requires `current_attempt_id = :attempt_id` on A8/A9, retained `workflow_execution_arn`, new UUIDv4 `execution_id`, and identical `new_context_digest` across retries).
  4. **Event literals:** Normatively `"ReservationReleaseRequested"` on `T8N` A2 and `"ProposalCreated"` on `T8N` A11.
  5. **Event fencing & `A2-Trust` (`+1` action on all paths):** `T8N` A8 checks `lease_epoch = :exp_ep` (distinct from `Reservation.generation`), and `A2-Trust` condition-checks `TRUST#AUDIT_KEY#<rel_skid>#<rel_skv>/CONTROL` (`status = "ACTIVE"`, `state_version = :tkv_rel`).

### 2.7 `T12-P` — Proposal Creation / Normal Expiry Finalization (`4 / 5` Actions — Approved Phase 5A Design Decisions)

- **Scope & Baseline Reconciliation:** Incorporates the approved Phase 5A design decisions into the proposed `v1.7.2` / `DDB-01A` §4.5 contract (**NOT IMPLEMENTED / `DRY_RUN`-Only**):
  1. **Separate variants (`D1`):** `T12-P-T1X` (**4 actions** with `TrustControl`; 3 without) uses the expiry receipt only; `T12-P-T1E` (**5 actions** with `TrustControl`; 4 without) uses expiry + proposal-creation receipts.
  2. **Expiry-key `TrustControl` (`D2`):** Only the expiry receipt signing key (`TRUST#AUDIT_KEY#<exp_skid>#<exp_skv>/CONTROL`, `status = "ACTIVE"`, `state_version = :tkv_exp`) is checked atomically. No second `TrustControl` check is added for the proposal-creation receipt key (already verified in `T1F`). Fail-closed hold on quarantine does not resolve **B7**.
  3. **Approved expiry & creation literals (`D3`):** `"ProposalExpiryIntentReserved"` (`T1X`/`T1E` `AuditOutbox` and `AuditReceipt`) and `"ProposalCreated"` (`T12-P-T1E` A4).
  4. **Finalization identity & `ClientRequestToken` (`D4`):** `finalization_id = hex(H("proposal-expiry-finalize-v1", proposal_id, expiry_id, canonical_required_receipt_digests, decimal(PV_pre)))` with JCS-ordered array `[exp_rcpt_d]` (`T12-P-T1X`) or `[exp_rcpt_d, prop_create_rcpt_d]` (`T12-P-T1E`). Verification fixtures (`prop-001`, `exp-001`, `PV_pre=2`, `EV_pre=1`, `TKV_EXP=1`, `exp_d="e"*64`, `create_d="c"*64`, `txn_payload_digest="a"*64`): `T12-P-T1X` `finalization_id = 52aeeac2f1f735f527d934460c4d0d7ec3607ff47758ee489c7f1a3a22773c5a`, `ClientRequestToken = 83ee2da9e777054321b0c2f71805401e`; `T12-P-T1E` `finalization_id = 063992432cbe0772c32a66d675edb98c0cbeaae82038770b57e26bfe06130635`, `ClientRequestToken = 02be0451d014cdb35090049023f01252`.

### 2.8 `T12-A` — Approval Expiry Finalization (`7` Actions — Approved Phase 6A/6B Design Decisions)

- **Scope & Baseline Reconciliation:** Incorporates the approved Phase 6A/6B design decisions into the proposed `v1.7.2` / `DDB-01A` §4.6 contract (**NOT IMPLEMENTED / `DRY_RUN`-Only**):
  1. **Seven distinct actions (`D1`):** Updates `Proposal` (`APPROVAL_EXPIRED_AUDIT_PENDING` → `EXPIRED`), `Decision` (`APPROVAL_EXPIRED_AUDIT_PENDING` → `APPROVAL_EXPIRED`, preserving `decision = "APPROVE"`), `ExpiryIntent` (`PENDING` → `AUDIT_CONFIRMED`), checks `ApprovalIntentReserved` and `ApprovalExpired` `AuditReceipt`s, checks `Grant` absent (`grant_id = H("iam03b-grant-v1", ...)`), and condition-checks **only** the expiry receipt signing key (`TRUST#AUDIT_KEY#<exp_skid>#<exp_skv>/CONTROL`, `status = "ACTIVE"`, `state_version = :tkv_exp`). Fail-closed hold on `TQ` quarantine keeps **B7** open.
  2. **Finalization identity & `ClientRequestToken` (`D2`):** `finalization_id = hex(H("approval-expiry-finalize-v1", proposal_id, decision_id, expiry_id, canonical_required_receipt_digests, canonical_pre_versions))` with JCS array `[approval_receipt_digest, expiry_receipt_digest]` and integer pre-version map `{"DECISION": DV_pre, "EXPIRY": EV_pre, "PROPOSAL": PV_pre}`. Verification fixture (`prop-001`, `dec-001`, `exp-001`, `app_d="b"*64`, `exp_d="e"*64`, `PV_pre=2`, `DV_pre=2`, `EV_pre=1`, `TKV_EXP=1`, `txn_payload_digest="a"*64`): `finalization_id = 66180269e3f1442e4942b8f4f8982e19e48d0d57af40e49872e75656e4e09a01`, `ClientRequestToken = 6b3bbf728cc78899ac90982cc7523c2d`.
  3. **Proposed schema additions (`D3`):** `Decision` adds `expiry_intent_id`, `expiry_receipt_id`, `expiry_receipt_digest`; `ExpiryIntent` adds `decision_id` (proposed DynamoDB attributes; not implemented in source code).

### 2.9 `B7` Alternative C — Emergency Quarantine-Release (`T11Q` → `T12-RQ` → `T8N-Q` — Approved Phase 7 Design Decisions)

- **Scope & Baseline Reconciliation:** Incorporates the approved **B7** Alternative C recovery workflow into the proposed `v1.7.2` / `DDB-01A` §4.7 contract (**NOT IMPLEMENTED / `DRY_RUN`-Only**; ordinary `T8N-V1..V6` unchanged):
  1. **Workflow & prerequisites:** `T11Q` (`10/11/12` actions) → `T12-RQ` (`8/9/10` actions) → `T8N-Q` (`10/13` actions with Option D `EXEC_ID` + `"ProposalCreated"`). Requires original release key `<rel_skid>#<rel_skv>` in `QUARANTINED` (post-`TQF`) + `TRUST_INCIDENT#<quarantine_id>` in `AUDIT_CONFIRMED`.
  2. **Emergency literal & schemas:** `"QuarantineReleaseRequested"`, `Reservation.status = QUARANTINE_RELEASE_AUDIT_PENDING`, `QuarantineRelease`, and `WITNESS_NONCE` (proposed schemas; not in source code).
  3. **Witness & Gateway (Approach B):** Asymmetric AWS KMS `ECC_NIST_P256` Witness key (`kms:Sign` + read-only DynamoDB on Witness), separate from emergency `AuditReceipt` key; operation-specific Gateways (`kms:Verify`, no `kms:Sign`, fixed-schema reconstruction + `txn_payload_digest` check, atomic `WITNESS_NONCE` consumption, `aws:SourceVpce` + SCPs).

### 2.10 Phase 7G.4-R2 Contracts (`T1`, `T3`/`T3F`, `T6`, `PolicyVersion`, RFC 8785 JCS — Approved Design Decisions)

- **Scope & Baseline Reconciliation:** Incorporates the approved Phase 7G.4-R2 design decisions (**NOT IMPLEMENTED / `DRY_RUN`-Only**):
  1. **RFC 8785 JCS & Length-Prefixed Hashing:** Canonical JSON uses RFC 8785 (JCS); transaction hashing uses length-prefixed `H(domain, fields...)` with `txn_payload_digest = hex(SHA-256("iam03b-txn-payload-v1\0" || jcs_bytes(canonical_txn_spec)))`. *(Existing `idempotency.py` `json.dumps` is not RFC 8785 conformant.)*
  2. **Option D Identity Model:** `ProposalAuthorizationProvider` issues `workflow_execution_arn` (retained across replacement proposals) and a new CSPRNG UUIDv4 `execution_id` per remediation attempt; both are immutable top-level `Proposal` attributes and bound in `ProposalContext` / `context_digest`.
  3. **`T1` Initial Creation Only (**6 actions**):** `T1` supports initial `Reservation` creation (`attribute_not_exists(PK)`, `generation = 1`) only, adding `Put EXEC_ID#<execution_id>/RESERVE` (`attribute_not_exists(PK)`) and `"ProposalCreated"` outbox. Expired `Reservation`s follow `T1X`/`T1E` → `T12-P` → `T11-V1` → `T12-R-V1` → `T8N-V1`.
  4. **`T3` / `T3F` & `PolicyVersion` (`9 / 8` actions):** `T3` Action 1 requires `Proposal.status = "APPROVAL_AUDIT_PENDING"` **only**. Both `T3` and `T3F` condition-check `POLICY_VERSION#<policy_version>/IMMUTABLE`. Expected-version-map keys: `T3` = `AUDIT_KEY_TRUST, DECISION, ISSUER_TRUST, PROPOSAL, RESERVATION`; `T3F` = `AUDIT_KEY_TRUST, DECISION, GRANT, ISSUER_TRUST, PROPOSAL, RESERVATION`.
  5. **`T6` (**11 actions**) & Dedicated `T6` Gateway:** Adds Action 11 `Put TXN_COMMIT#<execution_id>/T6` (`attribute_not_exists(PK)`), checks `POLICY_VERSION#<policy_version>/IMMUTABLE`, emits `"ExecutionClaimed"` outbox, and uses expected-version-map keys `AUDIT_KEY_TRUST, GRANT, ISSUER_TRUST, PROPOSAL, RESERVATION`. Dedicated `T6` Gateway enforces fixed transaction construction; **IAM alone does not enforce `ConditionExpression`s, attribute values, or commit-record immutability.**

### 2.11 Phase 2A.5 Architecture Owner Decisions (ADR-2A5-001..004)

- **Scope:** Incorporates the four approved Phase 2A.5 architecture decisions from [ADR-2A5-001..004](PHASE-2A.5-ARCHITECTURE-OWNER-DECISION-RECORD.md) (**NOT IMPLEMENTED / `DRY_RUN`-Only / NOT production-ready**):
  1. **`ADR-2A5-001` (`T1` 6-Action Baseline):** Retains the **6-action `T1`** contract; the 7-action `ATTEST_NONCE#<jti>/CONSUMED` proposal is **rejected** for the current baseline.
  2. **`ADR-2A5-002` (Attestation TTL):** Initial attestation TTL is **120 seconds** (design baseline subject to latency validation; not production-validated). Expired attestations fail closed; refresh preserves `workflow_execution_arn` and proposal identity where applicable.
  3. **`ADR-2A5-003` (Clock Uncertainty):** Provisional clock uncertainty target is **1 second** (not an established operational guarantee); system fails closed if clock health or bound cannot be established.
  4. **`ADR-2A5-004` (Tier-0 Step Functions Execution Role):** Accepted as a **Tier-0 TCB** with explicit residual cross-execution race risk if compromised (event-level serialization prevents duplicate proposals, but does not guarantee the legitimate execution wins a race). Separate authorization is required for IAM implementation and AWS deployment.

### 2.12 Phase 2B.1 Reconciliation (B2B-1..B2B-4)

- **Scope:** Incorporates approved Phase 2B.1 architecture decisions (**B2B-1** through **B2B-4**) into the `IAM-03B v1.7.2` change proposal and `DDB-01A` (`§1.2`, `§1.5`, `§1.6`, `§4.9`, `§5`). Implementation, Terraform, IAM policies, and AWS deployment remain **separately unauthorized** (`DRY_RUN`-only; `LIVE` remediation disabled).
  1. **`B2B-1` (Missing Entity Registration & F1 Reconciliation):** Registers `REVOCATION_POLICY` (`REVOCATION_POLICY#<policy_version>/IMMUTABLE`), `TRUST_INCIDENT` (`TRUST_INCIDENT#<quarantine_id>/STATE`), `TRUST_POLICY` (`TRUST_POLICY#<policy_version>/IMMUTABLE`), `PolicyActivation` (`POLICY#<policy_type>/ACTIVE`, `policy_type` ∈ `{GRANT_TTL, REVOCATION, TRUST, AUDIT_RETENTION}`), `Dispatch` (`DISPATCH#<execution_id>/CLAIM`), and `DispatchPermit` (`DISPATCH_PERMIT#<execution_id>/PERMIT`) in `DDB-01A §1.2`, along with complete action matrices for `T7` (9 actions), `T12-G` (8 actions), `T13` (7 actions), `T13F` (7 actions), `TQ` (4 actions), and `TQF` (3 actions) in `DDB-01A §4.9`. Approved `F1` literals reconciled with `DDB-01A §4.9`: `T7` expiry ID domain `"grant-expiry-v1"`, `T7` event type `"GrantExpiryIntentReserved"`, and `T13F` finalization domain `"iam03b-revocation-finalize-v1"`.
  2. **`B2B-2` (Reservation Lifecycle & Attribute Registry):** Documents all **11 `Reservation` states** (`HELD`, `EXPIRY_AUDIT_PENDING`, `APPROVAL_EXPIRY_AUDIT_PENDING`, `APPROVED_HOLD`, `EXECUTING`, `GRANT_EXPIRY_AUDIT_PENDING`, `REVOCATION_AUDIT_PENDING`, `REVOKED_HOLD`, `RELEASE_AUDIT_PENDING`, `QUARANTINE_RELEASE_AUDIT_PENDING`, `RELEASED`), full binding attributes (`proposal_id`, `expiry_intent_id`, `grant_id`, `execution_id`, `revocation_id`, `release_id`, `quarantine_release_id`, `deadline`), and the normative transition matrix (including expanded `T11-V1` through `T11-V6` mappings) in `DDB-01A §1.2` and `§1.5`.
  3. **`B2B-3` (`AuditOutbox` Archival & Policy-Controlled Removal — F5 Reconciled):** Defines the `AuditOutbox` archival 2-action `TransactWriteItems` metadata-finalization contract (`variant_id = "AUDIT_OUTBOX_ARCHIVE_FINALIZE"`, `operation_id = audit_id`, `canonical_expected_version_map = {"AUDIT_OUTBOX": <osv>}`) and 4-action `TransactWriteItems` removal contract (`variant_id = "AUDIT_OUTBOX_RETENTION_REMOVE"`, `operation_id = audit_id`, `canonical_expected_version_map = {"AUDIT_OUTBOX": <osv>, "AUDIT_RETENTION_POLICY_ACTIVE": <apv>}`) in `DDB-01A §5` across distinct physical keys (`AUDIT#<audit_id>/OUTBOX`, `AUDIT_RECEIPT#<audit_id>/VERIFIED`, `AUDIT_RETENTION_POLICY#<policy_version>/IMMUTABLE`, `POLICY#AUDIT_RETENTION/ACTIVE`), enforcing `state_version = :osv` and `#arch_at = :obs_arch_at AND #arch_at <= :max_archived_at` (`now_lower - grace`), preserving Action 4 active-pointer checking, `TransactGetItems` 4-item recovery (`LOGICALLY_DELETED_BY_AUTHORIZED_RETENTION` vs. `ATTRIBUTION_AMBIGUOUS`), post-10m & `TransactionInProgressException` handling, and `§8.1` IAM/SCP + application-level enforcement, while `AuditReceipt` records remain **permanent and immutable**.
  4. **`B2B-4` (`schema_version` & Migration Contract — F4 Reconciled):** Defines the uniform string `schema_version` (`"iam03b-v1"`) contract, exhaustive entity-by-entity coverage table, direct one-shot 2-action `COMPLETED` migration across all 7 legacy Phase 1 mutable entities (preserving `F6-04` `HELD` `Reservation` separate from `SET`-only non-`HELD` `Reservation`), canonical `AttributeValue` / RFC 8785 JCS + `N` normalization (`170`-char max), `"iam03b-migration-payload-v1\x00"` payload digest, `TransactGetItems` 2-item atomic recovery with full `COMMITTED` identity verification, and the `SCHEMA_MIGRATION` (`SCHEMA_MIGRATION#<migration_id>/STATE`) tracking entity in `DDB-01A §1.2` and `§1.6`. `T1` remains **6 actions**.

---

## 3. Before / After Transaction Action-Count Table

| Transaction | `IAM-03B v1.7.1` | `IAM-03B v1.7.2` (Approved Design) | Delta |
|---|---:|---:|---|
| **`T1`** | 5 | **6** | `+1` (`Put EXEC_ID#<execution_id>/RESERVE`; initial-only) |
| **`T3` / `T3F`** | 9 / 8 | **9 / 8** | `0` (`Proposal` `APPROVAL_AUDIT_PENDING` in `T3`; `POLICY_VERSION/.../IMMUTABLE`) |
| **`T6`** | 10 | **11** | `+1` (`Put TXN_COMMIT#<execution_id>/T6`; `"ExecutionClaimed"`; `T6` Gateway) |
| **`T5`** | 3 | **4** | `+1` (`ConditionCheck AuditKeyTrustControl[dec]`) |
| **`T11-V3`** | 5 | **5** | `0` (sticky `REJECTED` authoritative) |
| **`T12-R-V3`** | 5 | **6** | `+1` (`ConditionCheck AuditKeyTrustControl[rel]`) |
| **`T8E` (`PENDING_APPROVAL`)** | 11 | **11** | `-2` (Alt 1 omits A4/A5) `+1` (`AuditKeyTrustControl[rec]`) `+1` (`EXEC_ID`) |
| **`T8E` (`APPROVAL_AUDIT_PENDING` / `REJECTION_AUDIT_PENDING`)** | 12 | **14** | `+1` (`AuditKeyTrustControl[rec]`) `+1` (`EXEC_ID#<new_xid>/RESERVE`) |
| **`T8N` (`V1` no `Decision`)** | 10 | **10** | `-2` (Alt 1 omits A6/A7) `+1` (`AuditKeyTrustControl[rel]`) `+1` (`EXEC_ID`) |
| **`T8N` (`V2`–`V6` `Decision`-present)** | 11 | **13** | `+1` (`AuditKeyTrustControl[rel]`) `+1` (`EXEC_ID#<new_xid>/RESERVE`) |
| **`T12-P-T1X` (`T1X` expiry)** | 4 *(nominal)* | **4** *(3 w/o TrustControl)* | `-1` (no creation receipt on `T1X`) `+1` (`AuditKeyTrustControl[exp]`) |
| **`T12-P-T1E` (`T1E` expiry)** | 4 | **5** *(4 w/o TrustControl)* | `+1` (`ConditionCheck AuditKeyTrustControl[exp]`) |
| **`T12-A` (`T3X` approval expiry)** | 6 | **7** | `+1` (`ConditionCheck AuditKeyTrustControl[exp]`) |
| **`T11Q` (`B7` emergency release intent)** | — | **10 / 11 / 12** | New Alt C (`V1/V3=10`, `V2=11`, `V4–V6=12`, incl. `WITNESS_NONCE`) |
| **`T12-RQ` (`B7` emergency release finalizer)** | — | **8 / 9 / 10** | New Alt C (`V1/V3=8`, `V2=9`, `V4–V6=10`, incl. `WITNESS_NONCE`) |
| **`T8N-Q` (`B7` emergency reacquisition)** | — | **10 / 13** | New Alt C (`V1=10` Alt 1 + `EXEC_ID`, `V2–V6=13`; ordinary `T8N` unchanged) |

---

## 4. Trust-State & Permanent-Hold Semantics

- **Policy B (Sticky Finalized Rejection):** Once `T5` commits with A4 confirming the decision signing key was `ACTIVE`, `Proposal` and `Decision` transition to finalized `REJECTED` (`rejection_receipt_id` and `rejection_receipt_digest` persisted). Because a finalized rejection is a **negative** (non-executing) terminal decision, `T11-V3` does **not** require the decision signing key to remain `ACTIVE` after `T5` commits. By contrast, `T12-R-V3` must still verify via A6 that the **release** signing key (`<rel_skid>#<rel_skv>`) is `ACTIVE` at `T12-R-V3` commit time.
- **Strict Scope Boundary:** This Policy B sticky-rejection exception applies **solely** to finalizing/releasing a rejected proposal (`T11-V3` / `T12-R-V3`). It **never** authorizes S3 execution, grant issuance/consumption, or any weakening of positive authorization trust controls (`T3`, `T3F`, `T6`, `T7`, `T12-G`).
- **Permanent Hold Semantics:** If `T12-R-V3` fails closed on A6 because the release signing key was quarantined while `Reservation` is `RELEASE_AUDIT_PENDING`, `Reservation` remains persisted in `RELEASE_AUDIT_PENDING` at its unchanged `state_version` (`RV_pend`). **`PERMANENT_HOLD` is an operational classification (per `R13`-style policy), not a new persisted DynamoDB state.** No authorized recovery or abort transaction currently exists to clear `RELEASE_AUDIT_PENDING`.

| Trigger / Timing | `AuditKeyTrustControl` | Lifecycle Outcome |
|---|---|---|
| `TQ` before `T5` | `QUARANTINE_AUDIT_PENDING` / `QUARANTINED` | `T5` fails closed on A4; `Proposal`/`Decision` remain `REJECTION_AUDIT_PENDING`; `T11-V3`/`T12-R-V3` cannot run (`T8E` may still supersede). |
| `TQ` (dec key) after `T5` | `QUARANTINE_AUDIT_PENDING` / `QUARANTINED` | Sticky finalized `REJECTED` remains authoritative; `T11-V3` and `T12-R-V3` proceed (provided `rel` key is `ACTIVE`). |
| `TQ` (rel key) while `RELEASE_AUDIT_PENDING` | `QUARANTINE_AUDIT_PENDING` / `QUARANTINED` | `T12-R-V3` fails closed on A6; `Reservation` remains in `RELEASE_AUDIT_PENDING` at `RV_pend` (classified operationally as **permanent hold** under `R13`-style policy). `T8E` is ineligible on release states; `T8N` requires `RELEASED`. Incident escalation required; **no authorized recovery/abort transaction is defined**. |
| `TQ` after `T12-R-V3` | `QUARANTINE_AUDIT_PENDING` / `QUARANTINED` | `RELEASED` is already committed; `T8N` remains eligible with fresh `generation + 1` and fresh approval. |

---

## 5. Race-Condition Matrix

| Race Pair | Shared Contention Key | Winner & Outcome |
|---|---|---|
| **`T5` vs. `TQ` (dec key)** | `TRUST#AUDIT_KEY#<skid>#<skv>/CONTROL` | `TQ` first → `T5` fails A4; `T5` first → `REJECTED` committed, `TQ` still succeeds. |
| **`T12-R-V3` vs. `TQ` (rel key)** | `TRUST#AUDIT_KEY#<rel_skid>#<rel_skv>/CONTROL` | `TQ` first → `T12-R-V3` fails A6 (permanent hold in `RELEASE_AUDIT_PENDING`); `T12-R-V3` first → `RELEASED` committed, `TQ` still succeeds. |
| **`T5` vs. `T8E`** | `PROPOSAL#<pid>/STATE`, `DECISION#<did>/STATE` | Unchanged from `v1.7.1`: `T5` first blocks `T8E`; `T8E` first preserves pending `Proposal`/`Decision` for `T5` while replacing `Reservation`. |
| **`T8E` vs. `TQ` (rec key)** | `TRUST#AUDIT_KEY#<rec_skid>#<rec_skv>/CONTROL` | `TQ` first → `T8E` fails A6-Trust; `T8E` first → takeover committed, `TQ` still succeeds. |
| **`T8N` vs. `TQ` (rel key)** | `TRUST#AUDIT_KEY#<rel_skid>#<rel_skv>/CONTROL` | `TQ` first → `T8N` fails A2-Trust (`Reservation` remains `RELEASED`); `T8N` first → reacquisition committed, `TQ` still succeeds. |
| **`T12-P` vs. `TQ` (exp key)** | `TRUST#AUDIT_KEY#<exp_skid>#<exp_skv>/CONTROL` | `TQ` first → `T12-P` fails A5 (fail-closed hold; B7 remains OPEN); `T12-P` first → `EXPIRED` committed, `TQ` still succeeds. |
| **`T12-A` vs. `TQ` (exp key)** | `TRUST#AUDIT_KEY#<exp_skid>#<exp_skv>/CONTROL` | `TQ` first → `T12-A` fails A7 (fail-closed hold; B7 remains OPEN); `T12-A` first → `EXPIRED` / `APPROVAL_EXPIRED` committed, `TQ` still succeeds. |
| **`T11Q` vs. `T12-R`** | `RESERVATION` (`RV_pend`) & `TrustControl` | Mutually exclusive: `T12-R` requires `ACTIVE`; `T11Q` requires `QUARANTINED` (post-`TQF`). |
| **`T12-RQ` vs. `TQ` (emg key)** | `TRUST#AUDIT_KEY#<emg_skid>#<emg_skv>/CONTROL` | `TQ` first → `T12-RQ` fails closed; `T12-RQ` first → `RELEASED` committed (`T8N-Q` eligible). |

---

## 6. Cross-Document Impact Register

- **`IAM-03B-v1.7.1.md` (if promoted to `v1.7.2`):**
  - §8 `T5` (L432): update 3 actions → 4 actions + add A4 `ConditionCheck AuditKeyTrustControl`.
  - §8 `T12-R` (L599–L600): update rejection count 5 → 6 + add `AuditKeyTrustControl[rel]` check + permanent-hold rule on `RELEASE_AUDIT_PENDING`.
  - §15.14 (L980, L989) & §18 (L1310, L1316, L1324, L1337–L1346): update `T5=4`, `T12-R rejection=6`, and add `T5/TQ` and `T12-R-V3/TQ` concurrency pairs.
  - §16.8 (L1188): note `TQ` immediately blocks `T5` and `T12-R-V3` (for their respective signing keys).
- **`DDB-01A-durable-state-transactional-persistence-design.md`:**
  - §4 (L115), §4.1 (`T12-R-V3` L259), §4.2 (L271–L345): update `T5` to 4 actions (`ClientRequestToken` `version_map` includes `AUDIT_KEY_TRUST`), `T12-R-V3` to 6 actions, and §10 item 11 resolved upon `v1.7.2` approval.

---

## 7. Open Decisions & Blockers

1. **B8 — Policy B (`IAM-03B v1.7.2`):** **APPROVED as a design decision** (`T5 = 4`, `T11-V3 = 5`, `T12-R-V3 = 6`, sticky `REJECTED`). **NOT IMPLEMENTED / `DRY_RUN`-Only.**
2. **B1 — Normative `T4` rejection `event_type`:** **APPROVED as a design decision** (`ProposalRejectionIntentReserved`), subject to documentation validation.
3. **B7 — Emergency Quarantine-Release (`T11Q` → `T12-RQ` → `T8N-Q`):** **CLOSED at the design-decision and verified-contract level** (`DDB-01A` §4.7; `QuarantineReleaseRequested`, Witness KMS ECC P-256 + Approach B Gateways). **NOT IMPLEMENTED / `DRY_RUN`-Only.**
4. **B2 — `T8E` contract (`11 / 14` actions):** **APPROVED as a design decision** (`DDB-01A` §4.3; `"ProposalCreated"`, Option D `EXEC_ID`). **NOT IMPLEMENTED / `DRY_RUN`-Only.**
5. **B3 — `T8N` contract (`10 / 13` actions):** **APPROVED as a design decision** (`DDB-01A` §4.4; `"ProposalCreated"`, Option D `EXEC_ID`). **NOT IMPLEMENTED / `DRY_RUN`-Only.**
6. **B4 — `T12-P` contract (`4 / 5` actions):** **CLOSED at the design-decision and verified-contract level** (`DDB-01A` §4.5; `ProposalExpiryIntentReserved`, `ProposalCreated`). **NOT IMPLEMENTED / `DRY_RUN`-Only.**
7. **B5 — `T12-A` contract (`7` actions):** **CLOSED at the architecture-decision and independently verified contract level** (`DDB-01A` §4.6; `ApprovalIntentReserved` + `ApprovalExpired`). **NOT IMPLEMENTED / `DRY_RUN`-Only / Implementation-ready: No.**

---

## 8. Security & Correctness Review Checklist

- [x] All `TransactWriteItems` actions target distinct `(PK, SK)` pairs (4 in `T5`, 5 in `T11-V3`, 6 in `T12-R-V3`; no duplicate `AuditKeyTrustControl` key in `T12-R-V3`).
- [x] `T5` A4 and `T12-R-V3` A6 bind exact `signing_key_id`, `signing_key_version`, `status = "ACTIVE"`, and `state_version`.
- [x] `SIGNED_MANIFEST_V1` mandatory in `T5`; `DRY_RUN`-only and `LIVE` disabled preserved.
- [x] Sticky `REJECTED` policy does not weaken `T3F`/`T6`/`T7`/`T12-G` quarantine rules (only applies to denial finalization).

## 9. Approval Checklist

- [x] Architecture owner approves Policy B (**B8**: `T5 = 4`, `T11-V3 = 5`, `T12-R-V3 = 6`) and interim `R13`-style permanent hold on `RELEASE_AUDIT_PENDING` (design decision only; `B7` recovery/abort remains **OPEN**).
- [x] Architecture owner defines normative `T4` rejection `event_type` literal (**B1**: `ProposalRejectionIntentReserved`).
- [x] Architecture owner approves Phase 3A `T8E` design decisions (**B2**: `ProposalContext.execution_id`, Alt 1 `10 / 13` actions, `A6-Trust` `AuditKeyTrustControl`).
- [x] Architecture owner approves Phase 4A `T8N` design decisions (**B3**: `V1` Alt 1 `9` actions / `V2–V6` `12` actions, `reacquisition-proposal-v1`, `ReservationReleaseRequested`, `lease_epoch`, `A2-Trust` `AuditKeyTrustControl`).
- [x] Architecture owner approves Phase 5A `T12-P` design decisions (**B4**: `T12-P-T1X` `4` / `T12-P-T1E` `5` actions, `ProposalExpiryIntentReserved`, expiry-key `TrustControl`, JCS-ordered `finalization_id`).
- [x] Architecture owner approves Phase 6A/6B `T12-A` design decisions (**B5**: `7` actions with expiry-key `TrustControl`, `approval-expiry-finalize-v1` with integer `canonical_pre_versions`, proposed `Decision`/`ExpiryIntent` schema fields).
- [x] Architecture owner approves Phase 7G `B7` Alternative C design decisions (**B7**: `T11Q` `10/11/12` → `T12-RQ` `8/9/10` → `T8N-Q` `10/13`, `QuarantineReleaseRequested`, `QUARANTINE_RELEASE_AUDIT_PENDING`, `QuarantineRelease`, `WITNESS_NONCE`, Witness KMS ECC P-256 + Approach B Gateways).
- [x] Architecture owner approves Phase 7G.4-R2 design decisions (`T3` `APPROVAL_AUDIT_PENDING`, `T3`/`T3F`/`T6` `expected_version_map` keys, RFC 8785 JCS, length-prefixed hashing, Option D identity model + `EXEC_ID` reservation, `T1` initial-only `6` actions, `T6` `11` actions with `TXN_COMMIT#<execution_id>/T6` and dedicated `T6` Gateway, `POLICY_VERSION#<policy_version>/IMMUTABLE`, `ProposalCreated`, `ExecutionClaimed`).
- [x] Architecture owner approves Phase 2A.5 decisions (`ADR-2A5-001` 6-action `T1` retained / 7-action `ATTEST_NONCE` rejected, `ADR-2A5-002` 120s initial attestation TTL, `ADR-2A5-003` provisional 1s clock uncertainty target, `ADR-2A5-004` Tier-0 Step Functions execution-role TCB with residual cross-execution race risk).
- [x] Architecture owner approves Phase 2B.1 reconciliation decisions (`B2B-1` missing entities + `T7`/`T12-G`/`T13`/`T13F`/`TQ`/`TQF` matrices, `B2B-2` 11-state `Reservation` lifecycle & attribute registry, `B2B-3` `AuditOutbox` archival & `AUDIT_RETENTION_POLICY` removal preserving permanent `AuditReceipt`, `B2B-4` uniform `schema_version` & `SCHEMA_MIGRATION` contract; `T1` retained at 6 actions).
- [ ] Separate implementation authorization for IAM policies, Terraform, AWS deployment, RFC 8785 JCS library conformance, and Phase 2+ DynamoDB/KMS validation required before code, Terraform, or IAM changes (`DRY_RUN`-only; `LIVE` remediation disabled; NOT production-ready).
