import sys
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from time import monotonic
from unittest.mock import Mock

PROJECT_ROOT = Path(__file__).resolve().parents[1]

REMEDIATION_PATH = PROJECT_ROOT / "lambda" / "remediation_engine"

sys.path.insert(0, str(REMEDIATION_PATH))

from idempotency import IdempotencyStore, EventStatus
from remediation_engine import remediate_s3_bucket
from error_handler import AuthorizationError

BUCKET_NAME = "test-security-bucket"
APPROVER = "security-approver-01"
EVENT_ID = "event-approval-001"


class TestApprovalWorkflow(unittest.TestCase):
    """IAM-03A D-01: mandatory human approval workflow acceptance tests.

    Exercises the IdempotencyStore approval proposal / one-use grant
    lifecycle together with the remediation engine's approval-grant
    requirement. Remediation is fail-closed: no valid grant, no execution.
    """

    def setUp(self):
        self.store = IdempotencyStore()
        self.s3_client = Mock()

    def _claim_event(self, event_id=EVENT_ID, now=100.0):
        owner_token = self.store.claim_event_with_lease(
            event_id, lease_seconds=60, now=now
        )
        self.assertIsNotNone(owner_token)
        return owner_token

    def _create_proposal(
        self, event_id=EVENT_ID, bucket_name=BUCKET_NAME,
        now=100.0, deadline_seconds=300.0
    ):
        self._claim_event(event_id, now=now)
        proposal = self.store.create_approval_proposal(
            event_id=event_id,
            bucket_name=bucket_name,
            bucket_arn=f"arn:aws:s3:::{bucket_name}",
            account="123456789012",
            region="us-east-1",
            action="BLOCK_PUBLIC_ACCESS",
            execution_id="exec-001",
            attempt_id="attempt-001",
            deadline_seconds=deadline_seconds,
            now=now,
        )
        return proposal

    def _approve_and_consume(self, proposal, now=150.0):
        grant_token = self.store.approve_proposal(
            proposal["proposal_id"], APPROVER, now=now
        )
        self.assertIsNotNone(grant_token)
        return grant_token

    # ---------------------------------------------------------------
    # D-01: Approval
    # ---------------------------------------------------------------

    def test_remediation_cannot_execute_without_approval(self):
        # Remediation requires a non-None approval grant; fail closed.
        with self.assertRaises(AuthorizationError):
            remediate_s3_bucket(BUCKET_NAME, self.s3_client, dry_run=True)
        self.s3_client.put_public_access_block.assert_not_called()

    def test_valid_approval_permits_authorized_operation(self):
        now = monotonic()
        proposal = self._create_proposal(now=now, deadline_seconds=300.0)
        self.assertIsNotNone(proposal)
        grant_token = self._approve_and_consume(proposal, now=now + 1.0)
        result = remediate_s3_bucket(
            BUCKET_NAME,
            self.s3_client,
            dry_run=True,
            approval_grant=grant_token,
            proposal_id=proposal["proposal_id"],
            idempotency_store=self.store,
        )
        self.assertEqual(result["status"], "DRY_RUN")
        self.s3_client.put_public_access_block.assert_not_called()

    def test_valid_approval_permits_live_write_operation(self):
        now = monotonic()
        proposal = self._create_proposal(now=now, deadline_seconds=300.0)
        grant_token = self._approve_and_consume(proposal, now=now + 1.0)
        result = remediate_s3_bucket(
            BUCKET_NAME,
            self.s3_client,
            dry_run=False,
            approval_grant=grant_token,
            proposal_id=proposal["proposal_id"],
            idempotency_store=self.store,
        )
        self.assertEqual(result["status"], "SUCCESS")
        self.s3_client.put_public_access_block.assert_called_once()

    def test_rejection_prevents_execution(self):
        proposal = self._create_proposal(now=100.0, deadline_seconds=300.0)
        self.assertIsNotNone(proposal)
        # Exercise the actual lifecycle method with a timeout so lock reentry
        # regressions fail the test instead of hanging the suite.
        with ThreadPoolExecutor(max_workers=1) as executor:
            self.assertTrue(executor.submit(
                self.store.reject_proposal,
                proposal["proposal_id"], APPROVER, 150.0,
            ).result(timeout=2))
        self.assertEqual(
            self.store.get_event_for_proposal(proposal["proposal_id"]).status,
            EventStatus.REJECTED,
        )
        self.assertIsNone(self.store.get_bucket_lock(BUCKET_NAME))
        self.assertFalse(
            self.store.reject_proposal("unknown-proposal", APPROVER, now=150.0)
        )
        self.assertFalse(
            self.store.consume_approval_grant(
                proposal["proposal_id"], "any-token", now=150.0
            )
        )
        self.assertFalse(
            self.store.is_approval_valid(proposal["proposal_id"], now=150.0)
        )

    def test_expired_approval_is_rejected(self):
        proposal = self._create_proposal(
            now=100.0, deadline_seconds=10.0
        )
        self.assertIsNotNone(proposal)
        with ThreadPoolExecutor(max_workers=1) as executor:
            self.assertTrue(executor.submit(
                self.store.expire_approval,
                proposal["proposal_id"], 110.0,
            ).result(timeout=2))
        self.assertEqual(
            self.store.get_event_for_proposal(proposal["proposal_id"]).status,
            EventStatus.EXPIRED,
        )
        self.assertIsNone(self.store.get_bucket_lock(BUCKET_NAME))
        self.assertIsNone(
            self.store.approve_proposal(
                proposal["proposal_id"], APPROVER, now=110.0
            )
        )
        self.assertFalse(
            self.store.is_approval_valid(proposal["proposal_id"], now=110.0)
        )

    def test_approval_cannot_be_reused(self):
        proposal = self._create_proposal(now=100.0, deadline_seconds=300.0)
        grant_token = self._approve_and_consume(proposal, now=150.0)
        # The one-use grant cannot be consumed a second time.
        self.assertTrue(self.store.consume_approval_grant(
            proposal["proposal_id"], grant_token,
            bucket_name=BUCKET_NAME, now=160.0,
        ))
        self.assertFalse(self.store.consume_approval_grant(
            proposal["proposal_id"], grant_token,
            bucket_name=BUCKET_NAME, now=160.0,
        ))



class TestBucketReservationLifecycle(unittest.TestCase):
    """IAM-03A D-09: bucket reservation lifecycle acceptance tests.

    Exercises bucket lock creation, bounded approval deadline, fixed
    generation during ownership, expired-lock takeover, and ownership
    gating on release.
    """

    def setUp(self):
        self.store = IdempotencyStore()

    def _claim_and_propose(
        self, event_id, bucket_name, now=100.0, deadline_seconds=300.0
    ):
        self.store.claim_event_with_lease(
            event_id, lease_seconds=60, now=now
        )
        return self.store.create_approval_proposal(
            event_id=event_id,
            bucket_name=bucket_name,
            bucket_arn=f"arn:aws:s3:::{bucket_name}",
            account="123456789012",
            region="us-east-1",
            action="BLOCK_PUBLIC_ACCESS",
            execution_id="exec-001",
            attempt_id="attempt-001",
            deadline_seconds=deadline_seconds,
            now=now,
        )

    def test_only_one_active_reservation_per_bucket(self):
        first = self._claim_and_propose("event-a", "bucket-1", now=100.0)
        self.assertIsNotNone(first)
        # A second active reservation for the same bucket is rejected.
        second = self._claim_and_propose("event-b", "bucket-1", now=150.0)
        self.assertIsNone(second)

    def test_reservation_has_bounded_approval_deadline(self):
        proposal = self._claim_and_propose(
            "event-deadline", "bucket-deadline", now=100.0,
            deadline_seconds=10.0
        )
        self.assertIsNotNone(proposal)
        self.assertEqual(proposal["deadline"], 110.0)
        # Approval after the bounded deadline is rejected.
        self.assertIsNone(
            self.store.approve_proposal(
                proposal["proposal_id"], APPROVER, now=110.0
            )
        )

    def test_generation_remains_fixed_during_ownership_period(self):
        first = self._claim_and_propose(
            "event-gen", "bucket-gen", now=100.0, deadline_seconds=300.0
        )
        self.assertIsNotNone(first)
        self.assertEqual(first["bucket_lock_generation"], 1)
        # While the lock is active, no new generation is assigned.
        self.assertIsNone(
            self._claim_and_propose("event-gen-2", "bucket-gen", now=150.0)
        )

    def test_expired_reservations_permit_controlled_takeover(self):
        first = self._claim_and_propose(
            "event-takeover", "bucket-takeover", now=100.0,
            deadline_seconds=10.0
        )
        self.assertIsNotNone(first)
        self.assertEqual(first["bucket_lock_generation"], 1)
        # After the deadline expires, ownership may be taken over with an
        # incremented generation.
        takeover = self._claim_and_propose(
            "event-takeover-2", "bucket-takeover", now=115.0,
            deadline_seconds=300.0
        )
        self.assertIsNotNone(takeover)
        self.assertEqual(takeover["bucket_lock_generation"], 2)

    def test_previous_owners_cannot_act_after_takeover(self):
        self._claim_and_propose(
            "event-stale", "bucket-stale", now=100.0, deadline_seconds=10.0
        )
        takeover = self._claim_and_propose(
            "event-stale-2", "bucket-stale", now=115.0,
            deadline_seconds=300.0
        )
        self.assertIsNotNone(takeover)
        self.assertEqual(takeover["bucket_lock_generation"], 2)
        # The previous generation (1) cannot release the lock after takeover.
        self.assertFalse(
            self.store.release_bucket_lock(
                "bucket-stale", "stale-owner-token", 1
            )
        )
        # A stale owner cannot release the current (generation 2) lock.
        self.assertFalse(
            self.store.release_bucket_lock(
                "bucket-stale", "stale-owner-token", 2
            )
        )


class TestApprovalSecurityControls(unittest.TestCase):
    """Security: rejection of stale generations, stale owners, and
    invalid/missing grants. Concurrency safety of reservations.
    """

    def setUp(self):
        self.store = IdempotencyStore()

    def _claim_and_propose(
        self, event_id, bucket_name, now=100.0, deadline_seconds=300.0
    ):
        self.store.claim_event_with_lease(
            event_id, lease_seconds=60, now=now
        )
        return self.store.create_approval_proposal(
            event_id=event_id,
            bucket_name=bucket_name,
            bucket_arn=f"arn:aws:s3:::{bucket_name}",
            account="123456789012",
            region="us-east-1",
            action="BLOCK_PUBLIC_ACCESS",
            execution_id="exec-001",
            attempt_id="attempt-001",
            deadline_seconds=deadline_seconds,
            now=now,
        )

    def test_stale_approval_generations_are_rejected(self):
        self._claim_and_propose(
            "event-stale-gen", "bucket-stale-gen", now=100.0,
            deadline_seconds=10.0
        )
        takeover = self._claim_and_propose(
            "event-stale-gen-2", "bucket-stale-gen", now=115.0,
            deadline_seconds=300.0
        )
        self.assertIsNotNone(takeover)
        self.assertEqual(takeover["bucket_lock_generation"], 2)
        # Stale generation 1 cannot release the lock after takeover to
        # generation 2.
        self.assertFalse(
            self.store.release_bucket_lock("bucket-stale-gen", "any-token", 1)
        )

    def test_stale_reservation_owners_are_rejected(self):
        self._claim_and_propose(
            "event-stale-owner", "bucket-stale-owner", now=100.0,
            deadline_seconds=10.0
        )
        takeover = self._claim_and_propose(
            "event-stale-owner-2", "bucket-stale-owner", now=115.0,
            deadline_seconds=300.0
        )
        self.assertIsNotNone(takeover)
        # A stale / unknown owner cannot release the current generation 2
        # lock.
        self.assertFalse(
            self.store.release_bucket_lock(
                "bucket-stale-owner", "stale-owner-token", 2
            )
        )

    def test_invalid_or_missing_grants_cannot_authorize_s3_writes(self):
        client = Mock()
        # Missing and unknown proposal grants are rejected at the boundary.
        for kwargs in (
            {},
            {"approval_grant": "forged", "proposal_id": "unknown"},
        ):
            with self.assertRaises(AuthorizationError):
                remediate_s3_bucket(
                    BUCKET_NAME, client, dry_run=False,
                    idempotency_store=self.store, **kwargs,
                )
        proposal = self._claim_and_propose(
            "event-invalid-grant", "bucket-invalid-grant", now=100.0,
            deadline_seconds=300.0
        )
        self.assertFalse(
            self.store.consume_approval_grant(
                proposal["proposal_id"], "invalid-grant-token", now=150.0
            )
        )
        client.put_public_access_block.assert_not_called()

    def test_wrong_bucket_and_stale_grant_cannot_write(self):
        client = Mock()
        proposal = self._claim_and_propose(
            "event-wrong-bucket", BUCKET_NAME, now=100.0
        )
        grant = self.store.approve_proposal(
            proposal["proposal_id"], APPROVER, now=101.0
        )
        with self.assertRaises(AuthorizationError):
            remediate_s3_bucket(
                "different-bucket", client, dry_run=False,
                approval_grant=grant, proposal_id=proposal["proposal_id"],
                idempotency_store=self.store,
            )
        client.put_public_access_block.assert_not_called()

        # A takeover increments the lock generation and invalidates the old grant.
        self.store.expire_approval(proposal["proposal_id"], now=400.0)
        replacement = self._claim_and_propose(
            "event-wrong-bucket-2", BUCKET_NAME, now=401.0
        )
        self.assertIsNotNone(replacement)
        with self.assertRaises(AuthorizationError):
            remediate_s3_bucket(
                BUCKET_NAME, client, dry_run=False,
                approval_grant=grant, proposal_id=proposal["proposal_id"],
                idempotency_store=self.store,
            )
        client.put_public_access_block.assert_not_called()

    def test_concurrent_grant_consumption_is_one_use(self):
        proposal = self._claim_and_propose(
            "event-concurrent-grant", "bucket-concurrent-grant", now=100.0
        )
        grant = self.store.approve_proposal(
            proposal["proposal_id"], APPROVER, now=101.0
        )
        with ThreadPoolExecutor(max_workers=10) as executor:
            results = list(executor.map(
                lambda _: self.store.consume_approval_grant(
                    proposal["proposal_id"], grant,
                    bucket_name="bucket-concurrent-grant", now=102.0,
                ),
                range(10),
            ))
        self.assertEqual(results.count(True), 1)

    def test_expired_rejected_and_replayed_grants_never_write(self):
        client = Mock()

        expired = self._claim_and_propose(
            "event-expired-grant", "bucket-expired-grant",
            now=monotonic() - 100.0, deadline_seconds=10.0,
        )
        expired_grant = self.store.approve_proposal(
            expired["proposal_id"], APPROVER, now=expired["deadline"] - 1.0
        )
        with self.assertRaises(AuthorizationError):
            remediate_s3_bucket(
                "bucket-expired-grant", client, dry_run=False,
                approval_grant=expired_grant,
                proposal_id=expired["proposal_id"],
                idempotency_store=self.store,
            )

        rejected = self._claim_and_propose(
            "event-rejected-grant", "bucket-rejected-grant", now=monotonic()
        )
        self.store.reject_proposal(rejected["proposal_id"], APPROVER)
        with self.assertRaises(AuthorizationError):
            remediate_s3_bucket(
                "bucket-rejected-grant", client, dry_run=False,
                approval_grant=rejected["approval_token"],
                proposal_id=rejected["proposal_id"],
                idempotency_store=self.store,
            )

        valid = self._claim_and_propose(
            "event-replayed-grant", "bucket-replayed-grant", now=monotonic()
        )
        valid_grant = self.store.approve_proposal(
            valid["proposal_id"], APPROVER
        )
        kwargs = {
            "dry_run": False,
            "approval_grant": valid_grant,
            "proposal_id": valid["proposal_id"],
            "idempotency_store": self.store,
        }
        result = remediate_s3_bucket("bucket-replayed-grant", client, **kwargs)
        self.assertEqual(result["status"], "SUCCESS")
        with self.assertRaises(AuthorizationError):
            remediate_s3_bucket("bucket-replayed-grant", client, **kwargs)
        client.put_public_access_block.assert_called_once()

    def test_concurrent_reservation_attempts_cannot_both_acquire_ownership(self):
        self.store.claim_event_with_lease(
            "event-concurrent", lease_seconds=60, now=100.0
        )
        with ThreadPoolExecutor(max_workers=10) as executor:
            results = list(
                executor.map(
                    lambda _: self.store.create_approval_proposal(
                        event_id="event-concurrent",
                        bucket_name="bucket-concurrent",
                        bucket_arn="arn:aws:s3:::bucket-concurrent",
                        account="123456789012",
                        region="us-east-1",
                        action="BLOCK_PUBLIC_ACCESS",
                        execution_id="exec-001",
                        attempt_id="attempt-001",
                        deadline_seconds=300.0,
                        now=100.0,
                    ),
                    range(10),
                )
            )
        successful = [result for result in results if result is not None]
        self.assertEqual(len(successful), 1)
        self.assertEqual(len(results), 10)
        self.assertEqual(successful[0]["bucket_lock_generation"], 1)


if __name__ == "__main__":
    unittest.main()
