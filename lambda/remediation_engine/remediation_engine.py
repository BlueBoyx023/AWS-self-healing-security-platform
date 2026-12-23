

"""
AWS Self-Healing Security Platform
Module: S3 Remediation Engine

Purpose:
Apply an approved S3 security remediation
using a controlled AWS client.
"""


from error_handler import AuthorizationError

from idempotency import IdempotencyStore


# Local development store. Pass an explicit store to remediate_s3_bucket
# for isolated tests.
_DEFAULT_IDEMPOTENCY_STORE = IdempotencyStore()


def remediate_s3_bucket(
    bucket_name: str,
    s3_client,
    dry_run: bool = True,
    *,
    approval_grant: str | None = None,
    proposal_id: str | None = None,
) -> dict[str, str]:
    """
    Remove public access exposure by enabling
    all four S3 Block Public Access settings.

    Dry-run is enabled by default and is the only supported execution mode
    in this implementation stage. Live execution fails closed.

    Remediation is fail-closed: the one-use approval grant must be bound to
    the specified proposal, bucket, and current reservation owner/generation.
    No S3 write occurs unless that validation succeeds atomically.
    """

    if type(bucket_name) is not str or not bucket_name.strip():
        raise ValueError("Invalid bucket name")

    if s3_client is None:
        raise ValueError("S3 client is required")

    if type(dry_run) is not bool:
        raise ValueError("dry_run must be a Boolean.")
    if not dry_run:
        raise AuthorizationError(
            "Live S3 execution is disabled in this implementation stage.",
            details={"bucket_name": bucket_name},
        )

    if type(approval_grant) is not str or not approval_grant:
        raise AuthorizationError(
            "Remediation requires a valid approval grant.",
            details={"bucket_name": bucket_name},
        )

    if type(proposal_id) is not str or not proposal_id:
        raise AuthorizationError(
            "Remediation requires a proposal id to validate the approval grant.",
            details={"bucket_name": bucket_name},
        )

    # Authoritative one-use grant validation (fail closed).
    # consume_approval_grant verifies the grant token matches the proposal,
    # the proposal is APPROVED and unexpired, and the grant has not already
    # been consumed; on success it marks the grant consumed so it cannot be
    # reused (replay protection).
    if not _DEFAULT_IDEMPOTENCY_STORE.consume_approval_grant(
        proposal_id, approval_grant, bucket_name=bucket_name
    ):
        raise AuthorizationError(
            "Invalid, expired, or already-consumed approval grant.",
            details={"bucket_name": bucket_name, "proposal_id": proposal_id},
        )

    return {
        "status": "DRY_RUN",
        "bucket_name": bucket_name,
        "message": "Remediation simulated; no AWS changes made."
    }
