

import sys
import unittest
from pathlib import Path
from time import monotonic
from unittest.mock import Mock

PROJECT_ROOT = Path(__file__).resolve().parents[1]

REMEDIATION_PATH = (
    PROJECT_ROOT / "lambda" / "remediation_engine"
)

sys.path.insert(0, str(REMEDIATION_PATH))

from remediation_engine import remediate_s3_bucket
from idempotency import IdempotencyStore


class TestRemediationEngine(unittest.TestCase):

    def setUp(self):
        self.s3_client = Mock()
        self.bucket_name = "test-security-bucket"
        self.store = IdempotencyStore()

    def _approved_grant(self):
        now = monotonic()
        self.store.claim_event_with_lease("test-event", now=now)
        proposal = self.store.create_approval_proposal(
            event_id="test-event",
            bucket_name=self.bucket_name,
            bucket_arn=f"arn:aws:s3:::{self.bucket_name}",
            account="123456789012",
            region="us-east-1",
            action="BLOCK_PUBLIC_ACCESS",
            execution_id="test-exec",
            attempt_id="test-attempt",
            now=now,
        )
        grant = self.store.approve_proposal(proposal["proposal_id"], "test-approver", now=now + 1.0)
        return proposal["proposal_id"], grant

    # T05: Dry-run must not modify AWS
    def test_dry_run(self):
        proposal_id, grant = self._approved_grant()
        result = remediate_s3_bucket(
            self.bucket_name,
            self.s3_client,
            dry_run=True,
            approval_grant=grant,
            proposal_id=proposal_id,
            idempotency_store=self.store,
        )

        self.assertEqual(result["status"], "DRY_RUN")
        self.s3_client.put_public_access_block.assert_not_called()

    # Successful remediation API call
    def test_successful_remediation(self):
        proposal_id, grant = self._approved_grant()
        result = remediate_s3_bucket(
            self.bucket_name,
            self.s3_client,
            dry_run=False,
            approval_grant=grant,
            proposal_id=proposal_id,
            idempotency_store=self.store,
        )

        self.assertEqual(result["status"], "SUCCESS")

        self.s3_client.put_public_access_block.assert_called_once()

    # Invalid bucket name
    def test_invalid_bucket_name(self):
        with self.assertRaises(ValueError):
            remediate_s3_bucket(
                "",
                self.s3_client,
                dry_run=False
            )

    # Missing S3 client
    def test_missing_s3_client(self):
        with self.assertRaises(ValueError):
            remediate_s3_bucket(
                self.bucket_name,
                None,
                dry_run=False
            )

    # AWS API failure
    def test_aws_api_failure(self):
        proposal_id, grant = self._approved_grant()
        self.s3_client.put_public_access_block.side_effect = (
            RuntimeError("Simulated AWS API failure")
        )

        result = remediate_s3_bucket(
            self.bucket_name,
            self.s3_client,
            dry_run=False,
            approval_grant=grant,
            proposal_id=proposal_id,
            idempotency_store=self.store,
        )

        self.assertEqual(result["status"], "FAILED")
        self.assertIn("Simulated AWS API failure", result["message"])


if __name__ == "__main__":
    unittest.main()
