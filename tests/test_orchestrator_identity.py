import json
import sys
from pathlib import Path
from threading import Barrier, Thread
import unittest
from uuid import UUID

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lambda" / "remediation_engine"))

from idempotency import (
    EventStatus,
    IdempotencyStore,
    TrustedOrchestrationContext,
    TrustedProposalAuthorizationProvider,
    TrustedRuntimeConfig,
)
from orchestrator import submit_remediation_proposal


class FakeClock:
    def __init__(self, initial: float = 100.0):
        self.value = initial

    def __call__(self) -> float:
        return self.value


def make_event(
    event_id: str = "evt-orch-1",
    *,
    account: str = "123456789012",
    region: str = "us-east-1",
    bucket: str = "example-bucket",
) -> dict:
    return {
        "version": "0",
        "id": event_id,
        "source": "aws.config",
        "detail-type": "Config Rules Compliance Change",
        "account": account,
        "region": region,
        "time": "2026-01-01T00:00:00Z",
        "resources": [],
        "detail": {
            "newEvaluationResult": {
                "complianceType": "NON_COMPLIANT",
                "evaluationResultIdentifier": {
                    "evaluationResultQualifier": {
                        "resourceType": "AWS::S3::Bucket",
                        "resourceId": bucket,
                    }
                },
            }
        },
    }


class OrchestratorIdentityTests(unittest.TestCase):
    """Unit and in-process trust-boundary tests for Phase 2A.3 Option D.

    These tests verify Python boundary enforcement only; live AWS Step Functions
    provenance requires an authenticated Step Functions-to-Lambda boundary.
    """

    def setUp(self):
        self.clock = FakeClock()
        self.runtime = TrustedRuntimeConfig(
            partition="aws",
            account="123456789012",
            region="us-east-1",
            environment="test",
        )
        self.wf_arn = "arn:aws:states:us-east-1:123456789012:execution:remediate:exec-1"
        self.orch_ctx = TrustedOrchestrationContext.from_trusted_boundary(
            workflow_execution_arn=self.wf_arn,
            runtime_config=self.runtime,
        )
        self.provider = TrustedProposalAuthorizationProvider(
            runtime_config=self.runtime,
            orchestration_context=self.orch_ctx,
            policy_evaluator=lambda rtype, bname: rtype == "AWS::S3::Bucket" and bname == "example-bucket",
        )
        self.store = IdempotencyStore(
            trusted_environment="test",
            authorization_provider=self.provider,
            clock=self.clock,
        )

    def test_trusted_context_immutability_and_validation(self):
        with self.assertRaises(AttributeError):
            self.orch_ctx.workflow_execution_arn = "arn:aws:states:us-east-1:123456789012:execution:x:y"
        with self.assertRaises(PermissionError):
            TrustedRuntimeConfig(
                partition="aws",
                account="123456789012",
                region="us-east-1",
                environment="test",
                execution_mode="LIVE",
            )
        for bad_arn in (
            "arn:aws-us-gov:states:us-east-1:123456789012:execution:s:e",
            "arn:aws:states:us-west-2:123456789012:execution:s:e",
            "arn:aws:states:us-east-1:999999999999:execution:s:e",
            "not-an-arn",
        ):
            with self.subTest(bad_arn=bad_arn), self.assertRaises(ValueError):
                TrustedOrchestrationContext.from_trusted_boundary(
                    workflow_execution_arn=bad_arn,
                    runtime_config=self.runtime,
                )

    def test_new_attempt_generates_uuidv4_and_binds_canonical_context(self):
        res = submit_remediation_proposal(
            make_event("evt-new-1"),
            store=self.store,
            orchestration_context=self.orch_ctx,
            authorization_provider=self.provider,
        )
        self.assertEqual(res["status"], "PROPOSAL_CREATED")
        parsed_uuid = UUID(res["execution_id"])
        self.assertEqual(parsed_uuid.version, 4)
        self.assertEqual(res["workflow_execution_arn"], self.wf_arn)
        ctx = json.loads(self.store.get_proposal_context(res["proposal_id"]).canonical_json)
        self.assertEqual(ctx["execution_id"], res["execution_id"])
        self.assertEqual(ctx["workflow_execution_arn"], self.wf_arn)

    def test_same_proposal_retry_and_lost_response_preserve_identity_pair(self):
        first = submit_remediation_proposal(
            make_event("evt-retry-1"),
            store=self.store,
            orchestration_context=self.orch_ctx,
            authorization_provider=self.provider,
        )
        second = submit_remediation_proposal(
            make_event("evt-retry-1"),
            store=self.store,
            orchestration_context=self.orch_ctx,
            authorization_provider=self.provider,
            event_owner_token=first["owner_token"],
        )
        self.assertEqual(second["proposal_id"], first["proposal_id"])
        self.assertEqual(second["execution_id"], first["execution_id"])
        self.assertEqual(second["workflow_execution_arn"], first["workflow_execution_arn"])
        self.assertEqual(second["context_digest"], first["context_digest"])

    def test_replacement_proposal_retains_workflow_arn_and_issues_new_uuidv4(self):
        first = submit_remediation_proposal(
            make_event("evt-repl-1"),
            store=self.store,
            orchestration_context=self.orch_ctx,
            authorization_provider=self.provider,
            deadline_seconds=10.0,
        )
        self.clock.value = 111.0  # legacy in-memory expired lock takeover window
        second = submit_remediation_proposal(
            make_event("evt-repl-2"),
            store=self.store,
            orchestration_context=self.orch_ctx,
            authorization_provider=self.provider,
        )
        self.assertEqual(second["status"], "PROPOSAL_CREATED")
        self.assertEqual(second["bucket_lock_generation"], 2)
        self.assertEqual(second["workflow_execution_arn"], first["workflow_execution_arn"])
        self.assertNotEqual(second["execution_id"], first["execution_id"])
        self.assertEqual(UUID(second["execution_id"]).version, 4)

    def test_forged_event_identity_is_ignored_and_direct_invocation_without_context_fails_closed(self):
        forged = make_event("evt-forged-1")
        forged["workflow_execution_arn"] = "arn:aws:states:us-east-1:123456789012:execution:evil:forged"
        forged["execution_id"] = "99999999-9999-4999-8999-999999999999"
        res = submit_remediation_proposal(
            forged,
            store=self.store,
            orchestration_context=self.orch_ctx,
            authorization_provider=self.provider,
        )
        self.assertEqual(res["workflow_execution_arn"], self.wf_arn)
        self.assertNotEqual(res["execution_id"], forged["execution_id"])

        for bad_ctx in (
            None,
            {"workflow_execution_arn": self.wf_arn, "partition": "aws", "account": "123456789012", "region": "us-east-1"},
        ):
            with self.subTest(bad_ctx=type(bad_ctx).__name__), self.assertRaises(PermissionError):
                submit_remediation_proposal(
                    make_event("evt-no-ctx"),
                    store=self.store,
                    orchestration_context=bad_ctx,  # type: ignore[arg-type]
                    authorization_provider=self.provider,
                )

    def test_wrong_event_account_or_region_fails_closed(self):
        for label, bad_evt in (
            ("wrong-account", make_event("evt-bad-acct", account="999999999999")),
            ("wrong-region", make_event("evt-bad-reg", region="us-west-2")),
        ):
            with self.subTest(label=label), self.assertRaises(PermissionError):
                submit_remediation_proposal(
                    bad_evt,
                    store=self.store,
                    orchestration_context=self.orch_ctx,
                    authorization_provider=self.provider,
                )

    def test_provider_exception_fails_closed_without_mutating_lease(self):
        def failing_policy(_rtype, _bname):
            raise RuntimeError("policy backend unavailable")

        failing_provider = TrustedProposalAuthorizationProvider(
            runtime_config=self.runtime,
            orchestration_context=self.orch_ctx,
            policy_evaluator=failing_policy,
        )
        store = IdempotencyStore(
            trusted_environment="test",
            authorization_provider=failing_provider,
            clock=self.clock,
        )
        with self.assertRaises(RuntimeError):
            submit_remediation_proposal(
                make_event("evt-fail-pol"),
                store=store,
                orchestration_context=self.orch_ctx,
                authorization_provider=failing_provider,
            )
        self.assertEqual(store.get_status("evt-fail-pol"), EventStatus.IN_PROGRESS)
        self.assertEqual(store._execution_ids, {})

    def test_concurrent_duplicate_requests_produce_one_identity_pair(self):
        owner = self.store.claim_event_with_lease("evt-conc-orch")
        barrier = Barrier(2)
        results = []

        def worker():
            barrier.wait()
            results.append(
                submit_remediation_proposal(
                    make_event("evt-conc-orch"),
                    store=self.store,
                    orchestration_context=self.orch_ctx,
                    authorization_provider=self.provider,
                    event_owner_token=owner,
                )
            )

        threads = [Thread(target=worker), Thread(target=worker)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()

        self.assertEqual(len(results), 2)
        self.assertEqual(results[0]["proposal_id"], results[1]["proposal_id"])
        self.assertEqual(results[0]["execution_id"], results[1]["execution_id"])
        self.assertEqual(len(self.store._execution_ids), 1)


if __name__ == "__main__":
    unittest.main()
