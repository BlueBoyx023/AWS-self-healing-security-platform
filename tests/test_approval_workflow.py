import sys
import unittest
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from decimal import Decimal, localcontext
from hashlib import sha256
import json
import math
from pathlib import Path
import random
from threading import Barrier, Thread
import struct
from uuid import uuid4
from collections.abc import Mapping

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lambda" / "remediation_engine"))

from idempotency import (
    DecisionType,
    EventStatus,
    IdempotencyStore,
    ProposalAuthorizationResult,
)


PARAMETERS = {
    "BlockPublicAcls": True,
    "IgnorePublicAcls": True,
    "BlockPublicPolicy": True,
    "RestrictPublicBuckets": True,
}


class Clock:
    value = 100.0

    def __call__(self):
        return self.value


class AdversarialOwnerToken(str):
    def __new__(cls, value):
        instance = super().__new__(cls, value)
        instance.eq_calls = 0
        instance.ne_calls = 0
        instance.strip_calls = 0
        return instance

    def __eq__(self, other):
        self.eq_calls += 1
        return True

    def __ne__(self, other):
        self.ne_calls += 1
        return False

    def strip(self):
        self.strip_calls += 1
        return super().strip()


class AdversarialReservationText(str):
    def __new__(cls, value):
        instance = super().__new__(cls, value)
        instance.eq_calls = 0
        instance.ne_calls = 0
        instance.hash_calls = 0
        return instance

    def __eq__(self, other):
        self.eq_calls += 1
        return True

    def __ne__(self, other):
        self.ne_calls += 1
        return False

    def __hash__(self):
        self.hash_calls += 1
        return super().__hash__()


class AdversarialReservationDeadline(float):
    def __new__(cls, value):
        instance = super().__new__(cls, value)
        instance.comparison_calls = 0
        return instance

    def __eq__(self, other):
        self.comparison_calls += 1
        return True

    def __ne__(self, other):
        self.comparison_calls += 1
        return False

    def __lt__(self, other):
        self.comparison_calls += 1
        return True

    def __le__(self, other):
        self.comparison_calls += 1
        return True

    def __gt__(self, other):
        self.comparison_calls += 1
        return True

    def __ge__(self, other):
        self.comparison_calls += 1
        return True


class TrackingLock:
    def __init__(self):
        from threading import Lock, get_ident
        self._lock = Lock()
        self._get_ident = get_ident
        self.owner = None

    def __enter__(self):
        self._lock.acquire()
        self.owner = self._get_ident()
        return self

    def __exit__(self, *_):
        self.owner = None
        self._lock.release()

    def owned_by_current_thread(self):
        return self.owner == self._get_ident()


class Provider:
    def __init__(self, parameters=None, execution_mode="DRY_RUN"):
        self.parameters = dict(PARAMETERS if parameters is None else parameters)
        self.execution_mode = execution_mode

    def authorize(self, event):
        return ProposalAuthorizationResult(
            event_id=event["id"], account=event["account"], region=event["region"],
            resource_id="example-bucket", bucket_name="example-bucket",
            bucket_arn="arn:aws:s3:::example-bucket", action="BLOCK_PUBLIC_ACCESS_V1",
            action_parameters=self.parameters, policy_decision="ALLOW", policy_version="p1",
            execution_id=str(uuid4()),
            attempt_id="attempt-1", execution_mode=self.execution_mode,
            workflow_execution_arn="arn:aws:states:us-east-1:123456789012:execution:s:e",
        )


def event(event_id="evt-1"):
    return {
        "version": "0", "id": event_id, "source": "aws.config",
        "detail-type": "Config Rules Compliance Change", "account": "123456789012",
        "region": "us-east-1", "time": "2026-01-01T00:00:00Z", "resources": [],
        "detail": {"newEvaluationResult": {"evaluationResultIdentifier": {
            "evaluationResultQualifier": {"resourceType": "AWS::S3::Bucket", "resourceId": "example-bucket"}
        }}},
    }


class ApprovalWorkflowTests(unittest.TestCase):
    def setUp(self):
        self.clock = Clock()
        self.store = IdempotencyStore(
            trusted_environment="test", authorization_provider=Provider(), clock=self.clock
        )

    def proposal(self, event_id="evt-1", deadline=30):
        self.clock.value = 100
        owner = self.store.claim_event_with_lease(event_id, lease_seconds=60)
        result = self.store.create_approval_proposal(owner, event(event_id), deadline)
        self.assertIsNotNone(result)
        return result

    def test_proposal_requires_trusted_authorization_component(self):
        clock = Clock()
        store = IdempotencyStore(trusted_environment="test", clock=clock)
        owner = store.claim_event_with_lease("evt-1")
        with self.assertRaises(PermissionError):
            store.create_approval_proposal(owner, event())

    def test_live_execution_mode_is_rejected_before_reservation(self):
        self.store._authorization_provider = Provider(execution_mode="LIVE")
        owner = self.store.claim_event_with_lease("evt-live")

        with self.assertRaises(PermissionError):
            self.store.create_approval_proposal(owner, event("evt-live"))

        self.assertEqual(self.store.get_status("evt-live"), EventStatus.IN_PROGRESS)
        self.assertIsNone(self.store.get_reservation_status("example-bucket"))

    def test_deadline_is_read_after_lock_acquisition(self):
        proposal = self.proposal(deadline=5)
        lock = TrackingLock()
        self.store._lock = lock
        self.store._clock = lambda: (
            self.clock.value if lock.owned_by_current_thread()
            else self.fail("deadline clock read outside the store lock")
        )
        result = []
        with self.store._lock:
            worker = Thread(target=lambda: result.append(
                self.store.begin_approval_decision(proposal["proposal_id"], "k")
            ))
            worker.start()
            self.clock.value = 106
        worker.join(2)
        self.assertEqual(result, [None])

    def test_owned_proposal_creation_rejects_expired_owner(self):
        self.clock.value = 100
        owner = self.store.claim_event_with_lease("evt-exp", lease_seconds=5)
        self.clock.value = 105
        self.assertIsNone(self.store.create_approval_proposal(owner, event("evt-exp")))

    def test_proposal_creation_rejects_nonfinite_and_boolean_deadlines(self):
        invalid_values = (float("nan"), float("inf"), float("-inf"), True, False)
        for index, deadline in enumerate(invalid_values):
            with self.subTest(deadline=deadline):
                event_id = f"evt-invalid-deadline-{index}"
                self.clock.value = 100.0
                owner = self.store.claim_event_with_lease(event_id)
                with self.assertRaises(ValueError):
                    self.store.create_approval_proposal(
                        owner, event(event_id), deadline_seconds=deadline
                    )
                self.assertEqual(self.store.get_status(event_id), EventStatus.IN_PROGRESS)
                self.assertIsNone(self.store.get_reservation_status("example-bucket"))

    def test_proposal_creation_rejects_finite_numeric_subclass_before_comparison(self):
        class AdversarialDuration(float):
            def __new__(cls, value):
                instance = super().__new__(cls, value)
                instance.comparison_calls = 0
                return instance

            def __le__(self, other):
                self.comparison_calls += 1
                # A negative duration would pass the old `<= 0` check.
                return False

        event_id = "evt-deadline-subclass"
        owner = self.store.claim_event_with_lease(event_id)
        deadline = AdversarialDuration(-1.0)
        with self.assertRaises(ValueError):
            self.store.create_approval_proposal(
                owner, event(event_id), deadline_seconds=deadline
            )
        self.assertEqual(deadline.comparison_calls, 0)
        self.assertEqual(self.store.get_status(event_id), EventStatus.IN_PROGRESS)
        self.assertIsNone(self.store.get_reservation_status("example-bucket"))

    def test_proposal_creation_rejects_overflowed_computed_deadline(self):
        event_id = "evt-deadline-overflow"
        self.clock.value = 1.7e308
        owner = self.store.claim_event_with_lease(event_id)
        self.assertIsNotNone(owner)
        with self.assertRaises(ValueError):
            self.store.create_approval_proposal(
                owner, event(event_id), deadline_seconds=1.7e308
            )
        self.assertEqual(self.store.get_status(event_id), EventStatus.IN_PROGRESS)
        self.assertIsNone(self.store.get_reservation_status("example-bucket"))

    def test_proposal_creation_rejects_integer_deadline_float_conversion_overflow(self):
        event_id = "evt-integer-deadline-overflow"
        self.clock.value = 100.0
        owner = self.store.claim_event_with_lease(event_id)
        with self.store._lock:
            event_record_before = self.store._events[event_id]
            events_before = dict(self.store._events)
            proposals_before = dict(self.store._proposals)
            reservations_before = dict(self.store._bucket_locks)
            intents_before = dict(self.store._decision_intents)
            requests_before = dict(self.store._decision_requests)

        with self.assertRaises(ValueError):
            self.store.create_approval_proposal(
                owner, event(event_id), deadline_seconds=10**10000
            )

        self.assertEqual(self.store.get_status(event_id), EventStatus.IN_PROGRESS)
        self.assertIsNone(self.store.get_reservation_status("example-bucket"))
        with self.store._lock:
            self.assertIs(self.store._events[event_id], event_record_before)
            self.assertEqual(self.store._events, events_before)
            self.assertEqual(self.store._proposals, proposals_before)
            self.assertEqual(self.store._bucket_locks, reservations_before)
            self.assertEqual(self.store._decision_intents, intents_before)
            self.assertEqual(self.store._decision_requests, requests_before)

    def test_proposal_creation_rejects_adversarial_owner_tokens(self):
        event_id = "evt-owner-subclass"
        owner_token = self.store.claim_event_with_lease(event_id, lease_seconds=60)
        forged_token = AdversarialOwnerToken("forged-owner")

        with self.assertRaises(ValueError):
            self.store.create_approval_proposal(forged_token, event(event_id))

        self.assertEqual(
            (forged_token.eq_calls, forged_token.ne_calls, forged_token.strip_calls),
            (0, 0, 0),
        )
        self.assertEqual(self.store.get_status(event_id), EventStatus.IN_PROGRESS)
        self.assertIsNone(self.store.get_reservation_status("example-bucket"))

        stored_token = AdversarialOwnerToken(owner_token)
        with self.store._lock:
            record = self.store._events[event_id]
            self.store._events[event_id] = replace(record, owner_token=stored_token)

        self.assertIsNone(
            self.store.create_approval_proposal(owner_token, event(event_id))
        )
        self.assertEqual(
            (stored_token.eq_calls, stored_token.ne_calls, stored_token.strip_calls),
            (0, 0, 0),
        )
        self.assertEqual(self.store.get_status(event_id), EventStatus.IN_PROGRESS)
        self.assertIsNone(self.store.get_reservation_status("example-bucket"))

        with self.store._lock:
            record = self.store._events[event_id]
            self.store._events[event_id] = replace(record, owner_token=owner_token)
        self.assertIsNotNone(
            self.store.create_approval_proposal(owner_token, event(event_id))
        )

    def test_concurrent_identical_decision_requests_recover_one_intent(self):
        proposal = self.proposal()
        with ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(
                lambda _: self.store.begin_approval_decision(proposal["proposal_id"], "same"),
                range(8),
            ))
        self.assertTrue(all(item == results[0] for item in results))
        self.assertEqual(results[0].decision, DecisionType.APPROVE)
        record = self.store.get_event_for_proposal(proposal["proposal_id"])
        self.assertFalse(record.grant_issued)
        self.assertEqual(record.status, EventStatus.APPROVAL_AUDIT_PENDING)
        self.assertFalse(hasattr(results[0], "owner_token"))

    def test_conflicting_decision_key_and_expiry_race_fail_closed(self):
        proposal = self.proposal(deadline=10)
        intent = self.store.begin_approval_decision(proposal["proposal_id"], "key")
        self.assertIsNotNone(intent)
        with self.assertRaises(ValueError):
            self.store.begin_rejection_decision(proposal["proposal_id"], "key")
        self.clock.value = 110
        expiry = self.store.begin_expiry_decision(proposal["proposal_id"], "expiry")
        self.assertIsNotNone(expiry)
        self.assertEqual(self.store.get_status("evt-1"), EventStatus.APPROVAL_AUDIT_EXPIRED_PENDING)
        self.assertIsNone(self.store.begin_approval_decision(proposal["proposal_id"], "late"))

    def test_expiry_races_approval_at_deadline_fail_closed(self):
        proposal = self.proposal(deadline=10)
        self.clock.value = 110
        with ThreadPoolExecutor(max_workers=2) as pool:
            approval = pool.submit(
                self.store.begin_approval_decision, proposal["proposal_id"], "race-approval"
            )
            expiry = pool.submit(
                self.store.begin_expiry_decision, proposal["proposal_id"], "race-expiry"
            )
            approval_result, expiry_result = approval.result(), expiry.result()
        self.assertIsNone(approval_result)
        self.assertIsNotNone(expiry_result)
        self.assertEqual(self.store.get_status("evt-1"), EventStatus.EXPIRY_AUDIT_PENDING)

    def test_grant_consumption_rejects_str_subclass_before_comparison(self):
        class AdversarialString(str):
            def __new__(cls, value):
                instance = super().__new__(cls, value)
                instance.eq_calls = 0
                instance.ne_calls = 0
                return instance

            def __eq__(self, other):
                self.eq_calls += 1
                return True

            def __ne__(self, other):
                self.ne_calls += 1
                return False

        proposal = self.proposal("evt-token-subclass")
        proposal_id = proposal["proposal_id"]
        with self.store._lock:
            event_id = self.store._proposals[proposal_id]
            record = self.store._events[event_id]
            self.store._events[event_id] = replace(
                record,
                status=EventStatus.APPROVED,
                grant_token="test-only-approved-token",
            )

        # A controlled in-memory fixture is needed because production has no
        # grant issuer. It constructs no production issuance path and exists
        # only to exercise the guarded consumption method.
        forged = AdversarialString("forged-token")
        self.assertFalse(
            self.store.consume_approval_grant(
                proposal_id, forged, bucket_name="example-bucket"
            )
        )
        self.assertEqual(forged.eq_calls, 0)
        self.assertEqual(forged.ne_calls, 0)
        self.assertFalse(self.store.get_event_for_proposal(proposal_id).grant_consumed)

        # Exact built-in strings continue through the ordinary token and
        # reservation checks, and successful consumption remains one-use.
        self.assertTrue(
            self.store.consume_approval_grant(
                proposal_id, "test-only-approved-token", bucket_name="example-bucket"
            )
        )
        self.assertFalse(
            self.store.consume_approval_grant(
                proposal_id, "test-only-approved-token", bucket_name="example-bucket"
            )
        )

    def test_concurrent_grant_consumption_succeeds_exactly_once(self):
        proposal = self.proposal("evt-concurrent-grant-consumption")
        proposal_id = proposal["proposal_id"]
        token = "test-only-concurrent-grant"
        with self.store._lock:
            event_id = self.store._proposals[proposal_id]
            record = self.store._events[event_id]
            self.store._events[event_id] = replace(
                record, status=EventStatus.APPROVED, grant_token=token
            )

        # Controlled internal approved state is only a test fixture because
        # the production audit-confirmed grant issuer is not implemented.
        attempts = 12
        barrier = Barrier(attempts)

        def consume(_):
            barrier.wait(timeout=5)
            return self.store.consume_approval_grant(
                proposal_id, token, bucket_name="example-bucket"
            )

        with ThreadPoolExecutor(max_workers=attempts) as pool:
            results = list(pool.map(consume, range(attempts)))

        self.assertEqual(sum(results), 1)
        self.assertEqual(results.count(True), 1)
        self.assertEqual(results.count(False), attempts - 1)
        status = self.store.get_event_for_proposal(proposal_id)
        self.assertEqual(status.status, EventStatus.APPROVED)
        self.assertTrue(status.grant_consumed)
        reservation = self.store.get_reservation_status("example-bucket")
        self.assertEqual(reservation.proposal_id, proposal_id)
        self.assertEqual(reservation.generation, proposal["bucket_lock_generation"])
        self.assertTrue(reservation.is_live)

    def test_old_grant_is_fenced_after_reservation_takeover(self):
        old = self.proposal("evt-old-grant-after-takeover", deadline=10)
        old_proposal_id = old["proposal_id"]
        old_token = "test-only-old-grant"
        # This controlled private-state fixture represents an approved grant
        # for testing consumption only; production has no grant issuer.
        with self.store._lock:
            old_event_id = self.store._proposals[old_proposal_id]
            old_record = self.store._events[old_event_id]
            self.store._events[old_event_id] = replace(
                old_record, status=EventStatus.APPROVED, grant_token=old_token
            )

        self.clock.value = 111.0
        replacement_event_id = "evt-replacement-after-old-grant"
        replacement_owner = self.store.claim_event_with_lease(replacement_event_id)
        replacement = self.store.create_approval_proposal(
            replacement_owner, event(replacement_event_id), deadline_seconds=30
        )
        self.assertIsNotNone(replacement)
        self.assertEqual(replacement["bucket_lock_generation"], 2)

        # Rewind only the injected test clock to keep the old grant within its
        # deadline and isolate reservation identity/generation fencing. The
        # production monotonic clock cannot move backward.
        self.clock.value = 105.0
        self.assertFalse(
            self.store.consume_approval_grant(
                old_proposal_id, old_token, bucket_name="example-bucket"
            )
        )
        self.assertFalse(self.store.get_event_for_proposal(old_proposal_id).grant_consumed)
        self.assertEqual(
            self.store.get_status(replacement_event_id), EventStatus.PENDING_APPROVAL
        )
        reservation = self.store.get_reservation_status("example-bucket")
        self.assertEqual(reservation.proposal_id, replacement["proposal_id"])
        self.assertEqual(reservation.generation, 2)

    def test_grant_consumption_rejects_stored_str_subclass_before_comparison(self):
        class AdversarialString(str):
            def __new__(cls, value):
                instance = super().__new__(cls, value)
                instance.eq_calls = 0
                instance.ne_calls = 0
                return instance

            def __eq__(self, other):
                self.eq_calls += 1
                return True

            def __ne__(self, other):
                self.ne_calls += 1
                return False

        proposal = self.proposal("evt-stored-token-subclass")
        proposal_id = proposal["proposal_id"]
        stored_token = AdversarialString("test-only-token")
        with self.store._lock:
            event_id = self.store._proposals[proposal_id]
            record = self.store._events[event_id]
            self.store._events[event_id] = replace(
                record,
                status=EventStatus.APPROVED,
                grant_token=stored_token,
            )

        self.assertFalse(self.store.consume_approval_grant(
            proposal_id, "test-only-token", bucket_name="example-bucket"
        ))
        self.assertEqual(stored_token.eq_calls, 0)
        self.assertEqual(stored_token.ne_calls, 0)
        self.assertFalse(self.store.get_event_for_proposal(proposal_id).grant_consumed)

    def test_grant_consumption_rejects_bucket_subclass_before_comparison(self):
        class AdversarialBucket(str):
            def __new__(cls, value):
                instance = super().__new__(cls, value)
                instance.eq_calls = 0
                instance.ne_calls = 0
                return instance

            def __eq__(self, other):
                self.eq_calls += 1
                return True

            def __ne__(self, other):
                self.ne_calls += 1
                return False

        proposal = self.proposal("evt-bucket-subclass")
        proposal_id = proposal["proposal_id"]
        with self.store._lock:
            event_id = self.store._proposals[proposal_id]
            record = self.store._events[event_id]
            self.store._events[event_id] = replace(
                record,
                status=EventStatus.APPROVED,
                grant_token="test-only-bucket-token",
            )

        forged_bucket = AdversarialBucket("different-bucket")
        self.assertFalse(
            self.store.consume_approval_grant(
                proposal_id, "test-only-bucket-token", bucket_name=forged_bucket
            )
        )
        self.assertEqual(forged_bucket.eq_calls, 0)
        self.assertEqual(forged_bucket.ne_calls, 0)
        self.assertFalse(self.store.get_event_for_proposal(proposal_id).grant_consumed)

    def test_begin_expiry_rejects_proposal_id_subclass(self):
        class AdversarialProposalId(str):
            def __new__(cls, value):
                instance = super().__new__(cls, value)
                instance.eq_calls = 0
                instance.ne_calls = 0
                return instance

            def __eq__(self, other):
                self.eq_calls += 1
                return True

            def __ne__(self, other):
                self.ne_calls += 1
                return False

        proposal = self.proposal("evt-proposal-id-subclass", deadline=5)
        self.clock.value = 105
        untrusted_proposal_id = AdversarialProposalId(proposal["proposal_id"])

        with self.assertRaises(ValueError):
            self.store.begin_expiry_decision(untrusted_proposal_id, "expiry-key")

        self.assertEqual(untrusted_proposal_id.eq_calls, 0)
        self.assertEqual(untrusted_proposal_id.ne_calls, 0)
        self.assertEqual(
            self.store.get_status("evt-proposal-id-subclass"),
            EventStatus.PENDING_APPROVAL,
        )

    def test_begin_expiry_rejects_mismatched_record_proposal_identity(self):
        proposal = self.proposal("evt-mismatched-proposal-id", deadline=5)
        self.clock.value = 105
        proposal_id = proposal["proposal_id"]

        with self.store._lock:
            event_id = self.store._proposals[proposal_id]
            record = self.store._events[event_id]
            self.store._events[event_id] = replace(
                record, proposal_id="different-proposal-id"
            )

        self.assertIsNone(
            self.store.begin_expiry_decision(proposal_id, "mismatched-expiry")
        )
        self.assertEqual(
            self.store.get_status("evt-mismatched-proposal-id"),
            EventStatus.PENDING_APPROVAL,
        )

    def test_expiry_after_reservation_takeover_cannot_mutate_replacement(self):
        old = self.proposal("evt-expiry-old", deadline=10)
        self.clock.value = 111
        new_event_id = "evt-expiry-new"
        new_owner = self.store.claim_event_with_lease(new_event_id)
        replacement = self.store.create_approval_proposal(
            new_owner, event(new_event_id), deadline_seconds=30
        )
        self.assertIsNotNone(replacement)

        self.assertIsNone(
            self.store.begin_expiry_decision(old["proposal_id"], "late-expiry")
        )
        self.assertEqual(
            self.store.get_status(new_event_id), EventStatus.PENDING_APPROVAL
        )
        reservation = self.store.get_reservation_status("example-bucket")
        self.assertEqual(reservation.proposal_id, replacement["proposal_id"])
        self.assertEqual(reservation.generation, 2)

    def test_expiry_fails_closed_on_malformed_stored_reservation_fields(self):
        proposal = self.proposal("evt-malformed-expiry-reservation", deadline=5)
        self.clock.value = 105
        proposal_id = proposal["proposal_id"]
        event_id = "evt-malformed-expiry-reservation"

        with self.store._lock:
            original_record = self.store._events[event_id]
            original_lock = self.store._bucket_locks["example-bucket"]

        malformed_cases = [
            ("record proposal", "record", "proposal_id", AdversarialReservationText(proposal_id)),
            ("record bucket", "record", "bucket_name", AdversarialReservationText("example-bucket")),
            ("record owner", "record", "bucket_lock_owner_token", AdversarialReservationText(original_record.bucket_lock_owner_token)),
            ("record generation bool", "record", "bucket_lock_generation", True),
            ("record deadline int", "record", "approval_deadline", int(original_record.approval_deadline)),
            ("record deadline nan", "record", "approval_deadline", float("nan")),
            ("record deadline infinity", "record", "approval_deadline", float("inf")),
            ("record deadline subclass", "record", "approval_deadline", AdversarialReservationDeadline(original_record.approval_deadline)),
            ("lock proposal", "lock", "proposal_id", AdversarialReservationText(proposal_id)),
            ("lock owner", "lock", "owner_token", AdversarialReservationText(original_lock.owner_token)),
            ("lock generation bool", "lock", "generation", True),
            ("lock deadline int", "lock", "deadline", int(original_lock.deadline)),
            ("lock deadline nan", "lock", "deadline", float("nan")),
            ("lock deadline infinity", "lock", "deadline", float("inf")),
            ("lock deadline subclass", "lock", "deadline", AdversarialReservationDeadline(original_lock.deadline)),
        ]

        for label, target, field, malformed_value in malformed_cases:
            with self.subTest(field=label):
                with self.store._lock:
                    bad_record = (
                        replace(original_record, **{field: malformed_value})
                        if target == "record"
                        else original_record
                    )
                    bad_lock = (
                        replace(original_lock, **{field: malformed_value})
                        if target == "lock"
                        else original_lock
                    )
                    self.store._events[event_id] = bad_record
                    self.store._bucket_locks["example-bucket"] = bad_lock

                self.assertFalse(
                    self.store._reservation_matches(
                        bad_record, proposal_id, bad_lock, self.clock()
                    )
                )
                self.assertIsNone(
                    self.store.begin_expiry_decision(proposal_id, f"bad-{label}")
                )
                self.assertEqual(self.store.get_status(event_id), EventStatus.PENDING_APPROVAL)
                with self.store._lock:
                    self.assertIs(self.store._events[event_id], bad_record)
                    self.assertIs(self.store._bucket_locks["example-bucket"], bad_lock)

                if isinstance(malformed_value, AdversarialReservationText):
                    self.assertEqual(
                        (malformed_value.eq_calls, malformed_value.ne_calls,
                         malformed_value.hash_calls),
                        (0, 0, 0),
                    )
                if isinstance(malformed_value, AdversarialReservationDeadline):
                    self.assertEqual(malformed_value.comparison_calls, 0)

        with self.store._lock:
            self.store._events[event_id] = original_record
            self.store._bucket_locks["example-bucket"] = original_lock
        self.assertIsNotNone(
            self.store.begin_expiry_decision(proposal_id, "valid-expiry-after-repair")
        )

    def test_takeover_rejects_bool_reservation_generation_without_mutation(self):
        old = self.proposal("evt-bool-generation-old", deadline=5)
        self.clock.value = 106
        with self.store._lock:
            original_lock = self.store._bucket_locks["example-bucket"]
            self.store._bucket_locks["example-bucket"] = replace(
                original_lock, generation=True
            )

        replacement_event_id = "evt-bool-generation-new"
        owner = self.store.claim_event_with_lease(replacement_event_id)
        self.assertIsNone(
            self.store.create_approval_proposal(
                owner, event(replacement_event_id), deadline_seconds=30
            )
        )
        self.assertEqual(self.store.get_status(replacement_event_id), EventStatus.IN_PROGRESS)
        self.assertEqual(self.store.get_status("evt-bool-generation-old"), EventStatus.PENDING_APPROVAL)
        with self.store._lock:
            self.assertIs(
                self.store._bucket_locks["example-bucket"].generation, True
            )
        self.assertEqual(old["bucket_lock_generation"], 1)

    def test_action_booleans_require_exact_bool_type(self):
        for value in (1, 0):
            parameters = dict(PARAMETERS)
            parameters["BlockPublicAcls"] = value
            event_id = f"evt-invalid-{value}"
            owner = self.store.claim_event_with_lease(event_id)
            self.store._authorization_provider = Provider(parameters)
            with self.assertRaises(ValueError):
                self.store.create_approval_proposal(owner, event(event_id))
            self.store._authorization_provider = Provider()

    def test_action_parameter_snapshot_is_immutable(self):
        parameters = dict(PARAMETERS)
        auth = ProposalAuthorizationResult(
            "evt", "123456789012", "us-east-1", "example-bucket", "example-bucket",
            "arn:aws:s3:::example-bucket", "BLOCK_PUBLIC_ACCESS_V1", parameters,
            "ALLOW", "p1", "11111111-1111-4111-8111-111111111111", "attempt", "DRY_RUN",
            "arn:aws:states:us-east-1:123456789012:execution:s:e",
        )
        parameters["BlockPublicAcls"] = False
        self.assertIs(auth.action_parameters["BlockPublicAcls"], True)
        with self.assertRaises(TypeError):
            auth.action_parameters["BlockPublicAcls"] = False

    def test_action_parameters_reject_nested_mutable_values(self):
        parameters = dict(PARAMETERS)
        parameters["BlockPublicAcls"] = {"enabled": True}
        with self.assertRaises(ValueError):
            ProposalAuthorizationResult(
                "evt", "123456789012", "us-east-1", "example-bucket", "example-bucket",
                "arn:aws:s3:::example-bucket", "BLOCK_PUBLIC_ACCESS_V1", parameters,
                "ALLOW", "p1", "11111111-1111-4111-8111-111111111111", "attempt", "DRY_RUN",
                "arn:aws:states:us-east-1:123456789012:execution:s:e",
            )

    def test_provider_source_mutation_cannot_change_proposal_context(self):
        class MutatingProvider(Provider):
            def authorize(self, original_event):
                authorization = super().authorize(original_event)
                self.parameters["BlockPublicAcls"] = False
                return authorization

        self.store._authorization_provider = MutatingProvider()
        owner = self.store.claim_event_with_lease("evt-provider-snapshot")
        proposal = self.store.create_approval_proposal(
            owner, event("evt-provider-snapshot")
        )

        context = json.loads(self.store.get_proposal_context(proposal["proposal_id"]).canonical_json)
        self.assertEqual(context["action_parameters"], PARAMETERS)

    def test_mapping_that_changes_while_captured_is_rejected(self):
        class ChangingMapping(Mapping):
            def __iter__(self):
                raise RuntimeError("concurrent mutation")

            def __len__(self):
                return len(PARAMETERS)

            def __getitem__(self, key):
                return PARAMETERS[key]

        with self.assertRaises(ValueError):
            ProposalAuthorizationResult(
                "evt", "123456789012", "us-east-1", "example-bucket", "example-bucket",
                "arn:aws:s3:::example-bucket", "BLOCK_PUBLIC_ACCESS_V1", ChangingMapping(),
                "ALLOW", "p1", "11111111-1111-4111-8111-111111111111", "attempt", "DRY_RUN",
                "arn:aws:states:us-east-1:123456789012:execution:s:e",
            )

    def test_mutating_context_during_proposal_creation_fails_closed(self):
        owner = self.store.claim_event_with_lease("evt-mutating-context")

        class ChangingParameters(Mapping):
            def __iter__(self):
                raise RuntimeError("mapping changed during snapshot")

            def __len__(self):
                return len(PARAMETERS)

            def __getitem__(self, key):
                return PARAMETERS[key]

        class ChangingProvider(Provider):
            def authorize(self, original):
                return ProposalAuthorizationResult(
                    original["id"], original["account"], original["region"],
                    "example-bucket", "example-bucket", "arn:aws:s3:::example-bucket",
                    "BLOCK_PUBLIC_ACCESS_V1", ChangingParameters(), "ALLOW", "p1",
                    "11111111-1111-4111-8111-111111111111", "attempt", "DRY_RUN",
                    "arn:aws:states:us-east-1:123456789012:execution:s:e",
                )

        self.store._authorization_provider = ChangingProvider()
        with self.assertRaises(ValueError):
            self.store.create_approval_proposal(owner, event("evt-mutating-context"))
        self.assertEqual(self.store.get_status("evt-mutating-context"), EventStatus.IN_PROGRESS)

    def test_expired_proposal_decision_cannot_mutate_replacement_reservation(self):
        old = self.proposal("evt-old", deadline=10)
        self.clock.value = 111
        new_event_id = "evt-new"
        new_owner = self.store.claim_event_with_lease(new_event_id)
        replacement = self.store.create_approval_proposal(
            new_owner, event(new_event_id), deadline_seconds=30
        )
        self.assertIsNotNone(replacement)

        self.assertIsNone(
            self.store.begin_approval_decision(old["proposal_id"], "old-intent")
        )
        lock = self.store.get_reservation_status("example-bucket")
        self.assertEqual(lock.proposal_id, replacement["proposal_id"])
        self.assertEqual(lock.generation, 2)

    def test_reservation_status_and_proposal_views_redact_capabilities(self):
        proposal = self.proposal("evt-redaction")
        reservation = self.store.get_reservation_status("example-bucket")
        compatibility_view = self.store.get_bucket_lock("example-bucket")
        proposal_view = self.store.get_event_for_proposal(proposal["proposal_id"])

        self.assertEqual(reservation, compatibility_view)
        self.assertEqual(reservation.proposal_id, proposal["proposal_id"])
        self.assertTrue(reservation.is_live)
        self.assertFalse(reservation.takeover_eligible)
        self.assertFalse(hasattr(reservation, "owner_token"))
        self.assertFalse(hasattr(proposal_view, "owner_token"))
        self.assertFalse(hasattr(proposal_view, "bucket_lock_owner_token"))
        self.assertFalse(hasattr(proposal_view, "grant_token"))
        self.assertFalse(hasattr(self.store.get_decision_intent("missing"), "owner_token"))
        self.assertFalse(hasattr(self.store, "release_bucket_lock"))

    def test_legacy_approval_rejection_and_expiry_methods_fail_closed(self):
        proposal = self.proposal("evt-legacy-methods", deadline=10)
        before = self.store.get_event_for_proposal(proposal["proposal_id"])
        reservation_before = self.store.get_reservation_status("example-bucket")

        self.assertIsNone(self.store.approve_proposal(proposal["proposal_id"], "caller"))
        self.assertFalse(self.store.reject_proposal(proposal["proposal_id"], "caller"))
        self.clock.value = 111
        self.assertFalse(self.store.expire_approval(proposal["proposal_id"]))

        after = self.store.get_event_for_proposal(proposal["proposal_id"])
        reservation_after = self.store.get_reservation_status("example-bucket")
        self.assertEqual(after.status, before.status)
        self.assertFalse(after.grant_issued)
        self.assertEqual(reservation_after.proposal_id, reservation_before.proposal_id)
        self.assertEqual(reservation_after.generation, reservation_before.generation)
        self.assertFalse(reservation_after.is_live)
        self.assertTrue(reservation_after.takeover_eligible)

    def test_active_bucket_reservation_blocks_another_proposal(self):
        first = self.proposal("evt-reservation-first", deadline=30)
        owner = self.store.claim_event_with_lease("evt-reservation-second")

        second = self.store.create_approval_proposal(
            owner, event("evt-reservation-second"), deadline_seconds=30
        )

        self.assertIsNotNone(first)
        self.assertIsNone(second)
        reservation = self.store.get_reservation_status("example-bucket")
        self.assertEqual(reservation.proposal_id, first["proposal_id"])
        self.assertEqual(reservation.generation, 1)

    def test_reservation_status_at_deadline_is_neither_live_nor_takeover_eligible(self):
        self.proposal("evt-reservation-boundary", deadline=30)
        self.clock.value = 130

        status = self.store.get_reservation_status("example-bucket")

        self.assertFalse(status.is_live)
        self.assertFalse(status.takeover_eligible)

    def test_takeover_increments_generation_and_stale_release_cannot_mutate_it(self):
        first = self.proposal("evt-reservation-old", deadline=10)
        with self.store._lock:
            old_lock = self.store._bucket_locks["example-bucket"]

        self.clock.value = 111
        second_event = "evt-reservation-new"
        second_owner = self.store.claim_event_with_lease(second_event)
        second = self.store.create_approval_proposal(
            second_owner, event(second_event), deadline_seconds=30
        )
        self.assertEqual(second["bucket_lock_generation"], 2)

        with self.store._lock:
            current_lock = self.store._bucket_locks["example-bucket"]
            self.assertFalse(self.store._do_release_bucket_lock(
                "example-bucket", old_lock.owner_token, old_lock.generation,
                first["proposal_id"],
            ))
            self.assertFalse(self.store._do_release_bucket_lock(
                "example-bucket", current_lock.owner_token, current_lock.generation,
                first["proposal_id"],
            ))
            self.assertFalse(self.store._do_release_bucket_lock(
                "example-bucket", current_lock.owner_token, current_lock.generation,
                second["proposal_id"],
            ))

        reservation = self.store.get_reservation_status("example-bucket")
        self.assertEqual(reservation.proposal_id, second["proposal_id"])
        self.assertEqual(reservation.generation, 2)

    def test_original_event_snapshot_is_detached_from_later_input_mutation(self):
        original = event()
        snapshot, canonical, digest = self.store._snapshot_original_event(original)

        original["detail"]["newEvaluationResult"]["evaluationResultIdentifier"][
            "evaluationResultQualifier"
        ]["resourceId"] = "mutated-after-capture"

        self.assertEqual(self.store._event_resource_id(snapshot), "example-bucket")
        self.assertEqual(canonical, self.store._jcs_canonicalize(snapshot))
        self.assertEqual(digest, sha256(canonical.encode("utf-8")).hexdigest())

    def test_original_event_snapshot_rejects_unreadable_mapping(self):
        class UnreadableMapping(Mapping):
            def __iter__(self):
                raise RuntimeError("mapping unavailable")

            def __len__(self):
                return len(event())

            def __getitem__(self, key):
                return event()[key]

        with self.assertRaises(ValueError):
            self.store._snapshot_original_event(UnreadableMapping())

    def test_proposal_context_digest_is_separate_from_original_event_digest(self):
        proposal = self.proposal()
        record = self.store.get_event_for_proposal(proposal["proposal_id"])
        self.assertNotEqual(record.proposal_context.digest, record.original_event_digest)

    def test_jcs_appendix_b_binary64_vectors(self):
        vectors = {
            "0000000000000000": "0", "8000000000000000": "0",
            "0000000000000001": "5e-324", "8000000000000001": "-5e-324",
            "7fefffffffffffff": "1.7976931348623157e+308",
            "ffefffffffffffff": "-1.7976931348623157e+308",
            "4340000000000000": "9007199254740992",
            "c340000000000000": "-9007199254740992",
            "4430000000000000": "295147905179352830000",
            "44b52d02c7e14af5": "9.999999999999997e+22",
            "44b52d02c7e14af6": "1e+23",
            "44b52d02c7e14af7": "1.0000000000000001e+23",
            "444b1ae4d6e2ef4e": "999999999999999700000",
            "444b1ae4d6e2ef4f": "999999999999999900000",
            "444b1ae4d6e2ef50": "1e+21",
            "3eb0c6f7a0b5ed8c": "9.999999999999997e-7",
            "3eb0c6f7a0b5ed8d": "0.000001",
            "41b3de4355555553": "333333333.3333332",
            "41b3de4355555554": "333333333.33333325",
            "41b3de4355555555": "333333333.3333333",
            "41b3de4355555556": "333333333.3333334",
            "41b3de4355555557": "333333333.33333343",
            "becbf647612f3696": "-0.0000033333333333333333",
            "43143ff3c1cb0959": "1424953923781206.2",
        }
        for encoded, expected in vectors.items():
            with self.subTest(encoded=encoded):
                value = struct.unpack(">d", bytes.fromhex(encoded))[0]
                self.assertEqual(IdempotencyStore._jcs_number(value), expected)

    def test_jcs_independent_of_decimal_context_and_handles_invalid_values(self):
        value = 9.999999999999997e22
        with localcontext() as ctx:
            ctx.prec = 5
            first = IdempotencyStore._jcs_number(value)
        with localcontext() as ctx:
            ctx.prec = 50
            second = IdempotencyStore._jcs_number(value)
        self.assertEqual(first, second)
        for invalid in (float("nan"), float("inf"), {"\ud800": 1}, "\udfff"):
            with self.subTest(invalid=repr(invalid)), self.assertRaises(ValueError):
                IdempotencyStore._jcs_canonicalize(invalid)
        self.assertEqual(
            IdempotencyStore._jcs_canonicalize({"\ue000": 1, "\U00010000": 2}),
            '{"𐀀":2,"":1}',
        )
        self.assertEqual(
            IdempotencyStore._jcs_canonicalize({"quote": "\"\\\n", "slash": "/"}),
            '{"quote":"\\\"\\\\\\n","slash":"/"}',
        )

    def test_jcs_ecmascript_number_boundary_vectors(self):
        vectors = (
            (-0.0, "0"),
            (1e-7, "1e-7"),
            (1e-6, "0.000001"),
            (1e20, "100000000000000000000"),
            (1e21, "1e+21"),
            (math.nextafter(1e21, 0.0), "999999999999999900000"),
        )
        for value, expected in vectors:
            with self.subTest(value=value):
                self.assertEqual(IdempotencyStore._jcs_number(value), expected)

    def test_jcs_nested_objects_arrays_and_escaping(self):
        nested = {
            "z": [True, False, None, {"b": 2, "a": 1.0}],
            "a": {"\t": "tab\nline", "empty": []},
        }
        self.assertEqual(
            IdempotencyStore._jcs_canonicalize(nested),
            '{"a":{"\\t":"tab\\nline","empty":[]},"z":[true,false,null,{"a":1,"b":2}]}',
        )
        with self.assertRaises(ValueError):
            IdempotencyStore._jcs_canonicalize({1: "non-str-key"})
        with self.assertRaises(ValueError):
            IdempotencyStore._jcs_canonicalize((1, 2))
        with self.assertRaises(ValueError):
            IdempotencyStore._jcs_number(2**53)

    def test_proposal_context_uses_iam03b_schema_domain_digest_and_option_d_identities(self):
        proposal = self.proposal("evt-option-d")
        ctx = self.store.get_proposal_context(proposal["proposal_id"])
        self.assertIsNotNone(ctx)
        parsed = json.loads(ctx.canonical_json)
        self.assertEqual(parsed["schema"], "iam03b-proposal-context-v1")
        self.assertEqual(len(parsed["execution_id"]), 36)
        self.assertEqual(
            parsed["workflow_execution_arn"],
            "arn:aws:states:us-east-1:123456789012:execution:s:e",
        )
        self.assertEqual(
            ctx.canonical_json,
            IdempotencyStore._jcs_canonicalize(parsed),
        )
        expected_digest = sha256(
            b"iam03b-context-v1\x00" + ctx.canonical_json.encode("utf-8")
        ).hexdigest()
        self.assertEqual(ctx.digest, expected_digest)

    def test_proposal_creation_rejects_malformed_execution_id_and_workflow_arn(self):
        for bad_exec_id, bad_wf_arn in (
            ("arn:aws:states:us-east-1:123456789012:execution:s:e", "arn:aws:states:us-east-1:123456789012:execution:s:e"),
            ("11111111-1111-1111-8111-111111111111", "arn:aws:states:us-east-1:123456789012:execution:s:e"),
            ("11111111-1111-4111-8111-111111111111".upper(), "arn:aws:states:us-east-1:123456789012:execution:s:e"),
            ("11111111-1111-4111-8111-111111111111", "not-an-arn"),
        ):
            with self.subTest(bad_exec_id=bad_exec_id, bad_wf_arn=bad_wf_arn):
                class BadIdentityProvider(Provider):
                    def authorize(self, evt):
                        return ProposalAuthorizationResult(
                            event_id=evt["id"], account=evt["account"], region=evt["region"],
                            resource_id="example-bucket", bucket_name="example-bucket",
                            bucket_arn="arn:aws:s3:::example-bucket", action="BLOCK_PUBLIC_ACCESS_V1",
                            action_parameters=self.parameters, policy_decision="ALLOW", policy_version="p1",
                            execution_id=bad_exec_id, attempt_id="attempt-1",
                            execution_mode=self.execution_mode, workflow_execution_arn=bad_wf_arn,
                        )

                self.store._authorization_provider = BadIdentityProvider()
                owner = self.store.claim_event_with_lease(f"evt-bad-{bad_exec_id[:8]}-{bad_wf_arn[:6]}")
                with self.assertRaises(ValueError):
                    self.store.create_approval_proposal(
                        owner, event(f"evt-bad-{bad_exec_id[:8]}-{bad_wf_arn[:6]}")
                    )

    def test_jcs_rejects_malicious_and_unusual_subclasses(self):
        class EvilInt(int):
            def __str__(self):
                return "999"

            def __repr__(self):
                return "999"

        class EvilFloat(float):
            def __repr__(self):
                return "0.0"

        class EvilStr(str):
            def __str__(self):
                return "evil"

        class EvilList(list):
            pass

        class EvilDict(dict):
            pass

        for bad in (
            EvilInt(1),
            EvilFloat(1.5),
            EvilStr("safe"),
            EvilList([1, 2]),
            EvilDict({"a": 1}),
            {EvilStr("k"): 1},
        ):
            with self.subTest(bad=type(bad).__name__):
                with self.assertRaises(ValueError):
                    IdempotencyStore._jcs_canonicalize(bad)
                with self.assertRaises(ValueError):
                    IdempotencyStore._canonical_context_value(bad)

    def test_jcs_integer_policy_boundaries(self):
        max_safe = 2**53 - 1
        min_safe = -(2**53 - 1)
        self.assertEqual(IdempotencyStore._jcs_number(max_safe), str(max_safe))
        self.assertEqual(IdempotencyStore._jcs_number(min_safe), str(min_safe))
        self.assertEqual(IdempotencyStore._jcs_number(1), "1")
        self.assertEqual(IdempotencyStore._jcs_number(1.0), "1")
        self.assertEqual(IdempotencyStore._jcs_number(float(2**53)), "9007199254740992")
        for out_of_range in (2**53, -(2**53), 2**63, -(2**63)):
            with self.subTest(out_of_range=out_of_range):
                with self.assertRaises(ValueError):
                    IdempotencyStore._jcs_number(out_of_range)
                with self.assertRaises(ValueError):
                    IdempotencyStore._canonical_context_value(out_of_range)

    def test_workflow_arn_must_match_authenticated_authorization_context(self):
        for label, bad_wf_arn in (
            ("partition-mismatch", "arn:aws-us-gov:states:us-east-1:123456789012:execution:s:e"),
            ("service-mismatch", "arn:aws:lambda:us-east-1:123456789012:execution:s:e"),
            ("region-mismatch", "arn:aws:states:us-west-2:123456789012:execution:s:e"),
            ("account-mismatch", "arn:aws:states:us-east-1:999999999999:execution:s:e"),
            ("extra-colon", "arn:aws:states:us-east-1:123456789012:execution:s:e:extra"),
            ("whitespace", "arn:aws:states:us-east-1:123456789012:execution:s:e bad"),
        ):
            with self.subTest(label=label):
                class MismatchedWorkflowProvider(Provider):
                    def authorize(self, evt):
                        return ProposalAuthorizationResult(
                            event_id=evt["id"], account=evt["account"], region=evt["region"],
                            resource_id="example-bucket", bucket_name="example-bucket",
                            bucket_arn="arn:aws:s3:::example-bucket", action="BLOCK_PUBLIC_ACCESS_V1",
                            action_parameters=self.parameters, policy_decision="ALLOW", policy_version="p1",
                            execution_id=str(uuid4()), attempt_id="attempt-1",
                            execution_mode=self.execution_mode, workflow_execution_arn=bad_wf_arn,
                        )

                self.store._authorization_provider = MismatchedWorkflowProvider()
                owner = self.store.claim_event_with_lease(f"evt-wf-{label}")
                with self.assertRaises(ValueError):
                    self.store.create_approval_proposal(owner, event(f"evt-wf-{label}"))

    def test_duplicate_execution_id_rejected_and_replacement_receives_new_execution_id(self):
        first = self.proposal("evt-dup-1", deadline=10)
        first_ctx = json.loads(self.store.get_proposal_context(first["proposal_id"]).canonical_json)
        self.clock.value = 111  # expire first lock (legacy in-memory takeover window)

        # Reusing first's execution_id on a new proposal must fail closed.
        class DuplicateExecutionProvider(Provider):
            def authorize(self, evt):
                return ProposalAuthorizationResult(
                    event_id=evt["id"], account=evt["account"], region=evt["region"],
                    resource_id="example-bucket", bucket_name="example-bucket",
                    bucket_arn="arn:aws:s3:::example-bucket", action="BLOCK_PUBLIC_ACCESS_V1",
                    action_parameters=self.parameters, policy_decision="ALLOW", policy_version="p1",
                    execution_id=first_ctx["execution_id"],
                    attempt_id="attempt-dup", execution_mode=self.execution_mode,
                    workflow_execution_arn=first_ctx["workflow_execution_arn"],
                )

        self.store._authorization_provider = DuplicateExecutionProvider()
        owner_dup = self.store.claim_event_with_lease("evt-dup-2")
        with self.assertRaises(PermissionError):
            self.store.create_approval_proposal(owner_dup, event("evt-dup-2"))

        # A replacement proposal with a fresh UUIDv4 execution_id succeeds and retains workflow ARN.
        class FreshExecutionProvider(Provider):
            def authorize(self, evt):
                return ProposalAuthorizationResult(
                    event_id=evt["id"], account=evt["account"], region=evt["region"],
                    resource_id="example-bucket", bucket_name="example-bucket",
                    bucket_arn="arn:aws:s3:::example-bucket", action="BLOCK_PUBLIC_ACCESS_V1",
                    action_parameters=self.parameters, policy_decision="ALLOW", policy_version="p1",
                    execution_id="22222222-2222-4222-8222-222222222222",
                    attempt_id="attempt-2", execution_mode=self.execution_mode,
                    workflow_execution_arn=first_ctx["workflow_execution_arn"],
                )

        self.store._authorization_provider = FreshExecutionProvider()
        second = self.store.create_approval_proposal(owner_dup, event("evt-dup-2"))
        second_ctx = json.loads(self.store.get_proposal_context(second["proposal_id"]).canonical_json)
        self.assertEqual(second["bucket_lock_generation"], 2)
        self.assertEqual(second_ctx["workflow_execution_arn"], first_ctx["workflow_execution_arn"])
        self.assertNotEqual(second_ctx["execution_id"], first_ctx["execution_id"])
        # Original proposal context remains unchanged.
        self.assertEqual(
            json.loads(self.store.get_proposal_context(first["proposal_id"]).canonical_json)["execution_id"],
            first_ctx["execution_id"],
        )

    def test_jcs_differential_against_independent_reference_implementation(self):
        def ref_jcs_number(val: int | float) -> str:
            if type(val) is int:
                return str(val)
            if val == 0.0:
                return "0"
            sign = "-" if val < 0 else ""
            with localcontext() as ctx:
                ctx.prec = 100
                dec = Decimal(repr(abs(val))).normalize()
                adj = dec.adjusted()
                if -6 <= adj < 21:
                    rendered = format(dec, "f")
                    if "." in rendered:
                        rendered = rendered.rstrip("0").rstrip(".")
                    return sign + rendered
                tup = dec.as_tuple()
                digits = "".join(str(d) for d in tup.digits).rstrip("0") or "0"
                mantissa = digits[0] + ("." + digits[1:] if len(digits) > 1 else "")
                exp_sign = "+" if adj >= 0 else ""
                return f"{sign}{mantissa}e{exp_sign}{adj}"

        def ref_jcs(val) -> str:
            if val is None:
                return "null"
            if val is True:
                return "true"
            if val is False:
                return "false"
            if type(val) in (int, float):
                return ref_jcs_number(val)
            if type(val) is str:
                return json.dumps(val, ensure_ascii=False, separators=(",", ":"))
            if type(val) is list:
                return "[" + ",".join(ref_jcs(item) for item in val) + "]"
            if type(val) is dict:
                keys = sorted(val.keys(), key=lambda k: k.encode("utf-16-be"))
                return "{" + ",".join(ref_jcs(k) + ":" + ref_jcs(val[k]) for k in keys) + "}"
            raise AssertionError(f"Unexpected type {type(val)}")

        rng = random.Random(20261226)
        samples = [
            0.0, -0.0, 1.0, -1.0, 1e-6, 1e-7, 1e20, 1e21,
            math.nextafter(1e21, 0.0), 5e-324, -5e-324,
            1.7976931348623157e308, -1.7976931348623157e308,
            2**53 - 1, -(2**53 - 1),
        ]
        for _ in range(200):
            exp = rng.randint(-308, 308)
            mant = rng.uniform(1.0, 10.0) * (-1 if rng.random() < 0.5 else 1)
            candidate = mant * (10.0 ** exp)
            if math.isfinite(candidate):
                samples.append(candidate)

        for sample in samples:
            with self.subTest(sample=sample):
                self.assertEqual(IdempotencyStore._jcs_canonicalize(sample), ref_jcs(sample))

        complex_payload = {
            "\U00010000": samples[:10],
            "\ue000": {"\x00\x08\x0c\n\r\t\"\\/": True, "n": None, "f": False},
            "nested": [{"z": -0.0, "a": 2**53 - 1}],
        }
        self.assertEqual(
            IdempotencyStore._jcs_canonicalize(complex_payload),
            ref_jcs(complex_payload),
        )

    def test_proposal_retry_reconciles_existing_identity_pair_without_reissuing(self):
        calls = []

        class CountingProvider(Provider):
            def authorize(self, evt):
                calls.append(evt["id"])
                return super().authorize(evt)

        self.store._authorization_provider = CountingProvider()
        owner = self.store.claim_event_with_lease("evt-retry-id")
        first = self.store.create_approval_proposal(owner, event("evt-retry-id"))
        second = self.store.create_approval_proposal(owner, event("evt-retry-id"))

        self.assertEqual(len(calls), 1)
        self.assertEqual(first, second)

        mutated_event = event("evt-retry-id")
        mutated_event["time"] = "2026-01-02T00:00:00Z"
        with self.assertRaises(PermissionError):
            self.store.create_approval_proposal(owner, mutated_event)

    def test_untrusted_event_identity_fields_cannot_override_provider_identities(self):
        injected = event("evt-injected-id")
        injected["execution_id"] = "99999999-9999-4999-8999-999999999999"
        injected["workflow_execution_arn"] = (
            "arn:aws:states:us-east-1:123456789012:execution:attacker:forged"
        )
        owner = self.store.claim_event_with_lease("evt-injected-id")
        proposal = self.store.create_approval_proposal(owner, injected)
        ctx = json.loads(self.store.get_proposal_context(proposal["proposal_id"]).canonical_json)
        self.assertNotEqual(ctx["execution_id"], injected["execution_id"])
        self.assertEqual(
            ctx["workflow_execution_arn"],
            "arn:aws:states:us-east-1:123456789012:execution:s:e",
        )

    def test_provider_returning_none_fails_closed_without_binding_execution_id(self):
        class DenyingProvider(Provider):
            def authorize(self, evt):
                return None

        self.store._authorization_provider = DenyingProvider()
        owner = self.store.claim_event_with_lease("evt-deny-provider")
        with self.assertRaises(PermissionError):
            self.store.create_approval_proposal(owner, event("evt-deny-provider"))
        self.assertEqual(self.store.get_status("evt-deny-provider"), EventStatus.IN_PROGRESS)
        self.assertEqual(self.store._execution_ids, {})

    def test_concurrent_duplicate_proposal_requests_reconcile_to_single_identity_pair(self):
        owner = self.store.claim_event_with_lease("evt-conc-prop")
        barrier = Barrier(2)
        results = []

        def worker():
            barrier.wait()
            results.append(
                self.store.create_approval_proposal(owner, event("evt-conc-prop"))
            )

        threads = [Thread(target=worker), Thread(target=worker)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()

        self.assertEqual(len(results), 2)
        self.assertEqual(results[0], results[1])
        self.assertEqual(len(self.store._execution_ids), 1)


if __name__ == "__main__":
    unittest.main()
