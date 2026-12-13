import sys
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

PROJECT_ROOT = Path(__file__).resolve().parents[1]
REMEDIATION_PATH = PROJECT_ROOT / "lambda" / "remediation_engine"
sys.path.insert(0, str(REMEDIATION_PATH))

from error_handler import AuthorizationError
import remediation_engine
from remediation_engine import remediate_s3_bucket


class TestRemediationEngine(unittest.TestCase):
    def setUp(self):
        self.s3_client = Mock()
        self.bucket_name = "test-security-bucket"

    def test_missing_grant_is_rejected_before_any_s3_operation(self):
        with self.assertRaises(AuthorizationError):
            remediate_s3_bucket(
                self.bucket_name,
                self.s3_client,
                dry_run=True,
                proposal_id="proposal-without-grant",
            )

        self.assertEqual(self.s3_client.mock_calls, [])

    def test_arbitrary_invalid_grant_is_rejected_before_any_s3_operation(self):
        with self.assertRaises(AuthorizationError):
            remediate_s3_bucket(
                self.bucket_name,
                self.s3_client,
                dry_run=True,
                approval_grant="caller-invented-token",
                proposal_id="unknown-proposal",
            )

        self.assertEqual(self.s3_client.mock_calls, [])

    def test_live_execution_is_disabled_before_authorization_or_s3(self):
        with self.assertRaises(AuthorizationError):
            remediate_s3_bucket(
                self.bucket_name,
                self.s3_client,
                dry_run=False,
                proposal_id="proposal-is-not-authority",
            )

        self.assertEqual(self.s3_client.mock_calls, [])

    def test_caller_cannot_inject_grant_validator(self):
        fake_store = Mock()
        fake_store.consume_approval_grant.return_value = True

        with self.assertRaises(TypeError):
            remediate_s3_bucket(
                self.bucket_name,
                self.s3_client,
                dry_run=True,
                approval_grant="caller-invented-token",
                proposal_id="caller-proposal",
                idempotency_store=fake_store,
            )

        fake_store.consume_approval_grant.assert_not_called()
        self.assertEqual(self.s3_client.mock_calls, [])

    def test_internal_validation_allows_dry_run_without_s3_write(self):
        # This isolates the DRY_RUN branch after the trusted store accepts a
        # candidate. It does not create a grant or test grant issuance.
        with patch.object(
            remediation_engine._DEFAULT_IDEMPOTENCY_STORE,
            "consume_approval_grant",
            return_value=True,
        ) as validate_grant:
            result = remediate_s3_bucket(
                self.bucket_name,
                self.s3_client,
                dry_run=True,
                approval_grant="opaque-candidate",
                proposal_id="proposal-from-trusted-path",
            )

        self.assertEqual(result["status"], "DRY_RUN")
        validate_grant.assert_called_once_with(
            "proposal-from-trusted-path",
            "opaque-candidate",
            bucket_name=self.bucket_name,
        )
        self.assertEqual(self.s3_client.mock_calls, [])

    def test_invalid_bucket_name(self):
        with self.assertRaises(ValueError):
            remediate_s3_bucket("", self.s3_client, dry_run=False)

    def test_bucket_name_subclass_is_rejected_before_authorization_or_s3(self):
        class AdversarialBucket(str):
            def __new__(cls, value):
                instance = super().__new__(cls, value)
                instance.strip_calls = 0
                instance.ne_calls = 0
                return instance

            def strip(self):
                self.strip_calls += 1
                return super().strip()

            def __ne__(self, other):
                self.ne_calls += 1
                return False

        bucket = AdversarialBucket("different-bucket")
        with self.assertRaises(ValueError):
            remediate_s3_bucket(bucket, self.s3_client, dry_run=True)

        self.assertEqual(bucket.strip_calls, 0)
        self.assertEqual(bucket.ne_calls, 0)
        self.assertEqual(self.s3_client.mock_calls, [])

    def test_missing_s3_client(self):
        with self.assertRaises(ValueError):
            remediate_s3_bucket(self.bucket_name, None, dry_run=False)


if __name__ == "__main__":
    unittest.main()
