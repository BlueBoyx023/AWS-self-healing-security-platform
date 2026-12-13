

from dataclasses import dataclass, replace
from enum import Enum
from hashlib import sha256
import json
import math
import copy
from threading import Lock
from time import monotonic
from types import MappingProxyType
from typing import Any, Callable, Mapping, Protocol
from uuid import uuid4
import warnings


class EventStatus(Enum):
    IN_PROGRESS = "IN_PROGRESS"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"
    PENDING_APPROVAL = "PENDING_APPROVAL"
    PROPOSAL_AUDIT_PENDING = "PROPOSAL_AUDIT_PENDING"
    APPROVAL_AUDIT_PENDING = "APPROVAL_AUDIT_PENDING"
    REJECTION_AUDIT_PENDING = "REJECTION_AUDIT_PENDING"
    EXPIRY_AUDIT_PENDING = "EXPIRY_AUDIT_PENDING"
    APPROVAL_AUDIT_EXPIRED_PENDING = "APPROVAL_AUDIT_EXPIRED_PENDING"
    REJECTION_AUDIT_EXPIRED_PENDING = "REJECTION_AUDIT_EXPIRED_PENDING"
    AUDIT_BLOCKED = "AUDIT_BLOCKED"
    APPROVED = "APPROVED"
    REJECTED = "REJECTED"
    EXPIRED = "EXPIRED"


class DecisionType(Enum):
    APPROVE = "APPROVE"
    REJECT = "REJECT"
    EXPIRE = "EXPIRE"


@dataclass(frozen=True)
class ProposalContext:
    """Immutable canonical proposal context and its store-computed digest."""

    canonical_json: str
    digest: str


@dataclass(frozen=True)
class ProposalAuthorizationResult:
    """Typed result that only a configured trusted Authorization provider may return.

    The result carries authorization evidence; it is not itself authentication.
    Proposal creation fails closed when no trusted provider is configured.
    """

    event_id: str
    account: str
    region: str
    resource_id: str
    bucket_name: str
    bucket_arn: str
    action: str
    action_parameters: Mapping[str, Any]
    policy_decision: str
    policy_version: str
    execution_id: str
    attempt_id: str
    execution_mode: str

    def __post_init__(self):
        # The only supported action has four immutable Boolean parameters.
        # Reject nested values rather than retaining provider-owned objects.
        parameters = _stable_mapping_snapshot(self.action_parameters)
        required_parameters = {
            "BlockPublicAcls",
            "IgnorePublicAcls",
            "BlockPublicPolicy",
            "RestrictPublicBuckets",
        }
        if (
            set(parameters) != required_parameters
            or any(type(parameters[name]) is not bool or parameters[name] is not True
                   for name in required_parameters)
        ):
            raise ValueError("Action parameters do not match the immutable approved action.")
        # All validation and serialization use this detached immutable snapshot.
        object.__setattr__(
            self, "action_parameters", MappingProxyType(parameters)
        )


class ProposalAuthorizationProvider(Protocol):
    """Trusted internal Authorization and Claim boundary; not a public API."""

    def authorize(
        self, original_event: Mapping[str, Any]
    ) -> ProposalAuthorizationResult | None:
        """Return an exclusively owned immutable result for this call.

        The provider must not mutate the result while the store snapshots it.
        This contract is for trusted composition-root code; the protocol or
        result type does not establish caller identity or authorization.
        """


def _stable_mapping_snapshot(value: Any) -> dict[str, Any]:
    if not isinstance(value, Mapping):
        raise ValueError("Expected a mapping for an immutable snapshot.")
    try:
        snapshot = dict(value)
    except RuntimeError as exc:
        raise ValueError("Mapping changed while being captured.") from exc
    if any(not isinstance(key, str) for key in snapshot):
        raise ValueError("Mapping keys must be strings.")
    return snapshot


@dataclass(frozen=True)
class DecisionIntent:
    """A reserved decision awaiting the later audit-confirmation stage."""

    intent_id: str
    proposal_id: str
    event_id: str
    decision: DecisionType
    bucket_name: str
    generation: int
    deadline: float
    created_at: float
    request_idempotency_key: str


@dataclass(frozen=True)
class _StoredDecisionIntent:
    """Store-only intent binding; its owner token is never returned by APIs."""

    intent: DecisionIntent
    owner_token: str


@dataclass(frozen=True)
class BucketLockRecord:
    generation: int
    owner_token: str
    deadline: float
    proposal_id: str | None = None


@dataclass(frozen=True)
class ReservationStatus:
    """Read-only reservation information without owner capabilities."""

    bucket_name: str
    proposal_id: str | None
    generation: int
    deadline: float
    is_live: bool
    takeover_eligible: bool


@dataclass(frozen=True)
class ProposalStatus:
    """Public proposal view with grant and owner capabilities redacted."""

    event_id: str
    status: EventStatus
    proposal_id: str | None
    approval_deadline: float | None
    bucket_name: str | None
    bucket_lock_generation: int | None
    proposal_context: ProposalContext | None
    original_event_digest: str | None
    decision_intent_id: str | None
    expiry_intent_id: str | None
    pending_decision: DecisionType | None
    grant_issued: bool
    grant_consumed: bool


@dataclass(frozen=True)
class EventRecord:
    status: EventStatus
    claimed_at: float | None = None
    lease_expires_at: float | None = None
    owner_token: str | None = None
    # Approval proposal fields
    proposal_id: str | None = None
    grant_token: str | None = None
    approval_deadline: float | None = None
    approver_identity: str | None = None
    bucket_lock_generation: int | None = None
    bucket_lock_owner_token: str | None = None
    bucket_name: str | None = None
    bucket_arn: str | None = None
    account: str | None = None
    region: str | None = None
    action: str | None = None
    execution_id: str | None = None
    attempt_id: str | None = None
    # Grant consumption tracking (one-use)
    grant_consumed: bool = False
    proposal_context: ProposalContext | None = None
    original_event_digest: str | None = None
    decision_intent_id: str | None = None
    expiry_intent_id: str | None = None
    pending_decision: DecisionType | None = None


class IdempotencyStore:

    _ALLOWED_TRANSITIONS = {
        EventStatus.IN_PROGRESS: {
            EventStatus.COMPLETED,
            EventStatus.FAILED,
            EventStatus.PENDING_APPROVAL,
        },
        EventStatus.PENDING_APPROVAL: {
            EventStatus.APPROVAL_AUDIT_PENDING,
            EventStatus.REJECTION_AUDIT_PENDING,
            EventStatus.EXPIRY_AUDIT_PENDING,
        },
        EventStatus.APPROVAL_AUDIT_PENDING: {
            EventStatus.APPROVAL_AUDIT_EXPIRED_PENDING,
        },
        EventStatus.REJECTION_AUDIT_PENDING: {
            EventStatus.REJECTION_AUDIT_EXPIRED_PENDING,
        },
    }

    def __init__(
        self,
        *,
        trusted_environment: str | None = None,
        authorization_provider: ProposalAuthorizationProvider | None = None,
        clock: Callable[[], float] | None = None,
    ):
        if trusted_environment is not None and (
            not isinstance(trusted_environment, str) or not trusted_environment.strip()
        ):
            raise ValueError("Trusted environment must be a non-empty string.")
        self._trusted_environment = trusted_environment
        if authorization_provider is not None and not callable(
            getattr(authorization_provider, "authorize", None)
        ):
            raise ValueError("Authorization provider must implement authorize().")
        if clock is not None and not callable(clock):
            raise ValueError("Clock must be callable.")
        self._authorization_provider = authorization_provider
        # Production instances use monotonic time. Clock injection is intended
        # only for deterministic tests and trusted composition roots.
        self._clock = clock if clock is not None else monotonic
        self._events = {}
        self._bucket_locks = {}
        self._proposals = {}
        self._decision_intents: dict[str, _StoredDecisionIntent] = {}
        self._decision_requests: dict[
            str, tuple[str, DecisionType, _StoredDecisionIntent]
        ] = {}
        self._lock = Lock()

    def _current_time(self) -> float:
        value = self._clock()
        if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value):
            raise ValueError("Time value must be a finite number.")
        return float(value)

    @staticmethod
    def _canonical_context_value(value: Any) -> Any:
        """Validate and copy JSON-compatible context before it is retained."""

        if value is None or isinstance(value, (str, bool, int)):
            return value
        if isinstance(value, float):
            if not math.isfinite(value):
                raise ValueError("Proposal context numbers must be finite.")
            return value
        if isinstance(value, Mapping):
            copied = {}
            for key, nested in value.items():
                if not isinstance(key, str):
                    raise ValueError("Proposal context keys must be strings.")
                copied[key] = IdempotencyStore._canonical_context_value(nested)
            return copied
        if isinstance(value, list):
            return [IdempotencyStore._canonical_context_value(item) for item in value]
        raise ValueError("Proposal context must contain only JSON-compatible values.")

    @staticmethod
    def _jcs_number(value: int | float) -> str:
        """Serialize an I-JSON number with JCS-compatible formatting.

        This custom implementation is tested against selected RFC 8785
        Appendix B vectors; those tests do not establish complete compliance.
        """

        if isinstance(value, bool):
            raise ValueError("Boolean values are not numbers in JCS serialization.")
        if isinstance(value, int):
            if abs(value) > (2**53 - 1):
                raise ValueError("JCS integers must be within the interoperable safe range.")
            return str(value)
        if not math.isfinite(value):
            raise ValueError("JCS numbers must be finite.")
        if value == 0:
            return "0"

        magnitude = abs(value)
        negative = value < 0
        rendered = repr(magnitude).lower()
        if "e" in rendered:
            mantissa, exponent_text = rendered.split("e", 1)
            exponent = int(exponent_text)
        else:
            mantissa, exponent = rendered, 0
        whole, dot, fraction = mantissa.partition(".")
        digits = whole + (fraction if dot else "")
        decimal_position = len(whole) + exponent
        while len(digits) > 1 and digits.startswith("0"):
            digits = digits[1:]
            decimal_position -= 1
        digits = digits.rstrip("0") or "0"

        if 1e-6 <= magnitude < 1e21:
            if decimal_position <= 0:
                output = "0." + ("0" * -decimal_position) + digits
            elif decimal_position >= len(digits):
                output = digits + ("0" * (decimal_position - len(digits)))
            else:
                output = digits[:decimal_position] + "." + digits[decimal_position:]
        else:
            exponent_value = decimal_position - 1
            scientific_mantissa = digits[0]
            if len(digits) > 1:
                scientific_mantissa += "." + digits[1:]
            sign = "+" if exponent_value >= 0 else ""
            output = f"{scientific_mantissa}e{sign}{exponent_value}"
        return ("-" if negative else "") + output

    @classmethod
    def _jcs_canonicalize(cls, value: Any) -> str:
        """Canonicalize parsed JSON values using RFC 8785 key and number rules."""

        if value is None:
            return "null"
        if value is True:
            return "true"
        if value is False:
            return "false"
        if isinstance(value, (int, float)):
            return cls._jcs_number(value)
        if isinstance(value, str):
            try:
                value.encode("utf-8")
            except UnicodeEncodeError as exc:
                raise ValueError("JCS strings must contain valid Unicode scalars.") from exc
            return json.dumps(value, ensure_ascii=False, separators=(",", ":"))
        if isinstance(value, list):
            return "[" + ",".join(cls._jcs_canonicalize(item) for item in value) + "]"
        if isinstance(value, Mapping):
            if any(not isinstance(key, str) for key in value):
                raise ValueError("JCS object keys must be strings.")
            try:
                keys = sorted(value, key=lambda key: key.encode("utf-16-be"))
            except UnicodeEncodeError as exc:
                raise ValueError("JCS object keys must contain valid Unicode scalars.") from exc
            return "{" + ",".join(
                cls._jcs_canonicalize(key) + ":" + cls._jcs_canonicalize(value[key])
                for key in keys
            ) + "}"
        raise ValueError("JCS input must contain only JSON-compatible values.")

    @classmethod
    def _snapshot_original_event(cls, event: Mapping[str, Any]) -> tuple[dict[str, Any], str, str]:
        """Capture and canonicalize an exclusively owned event mapping.

        Callers must not mutate ``event`` concurrently during this call. A
        Python mapping has no general atomic-snapshot operation; one deep copy
        detaches the accepted data but cannot prove a concurrent writer did
        not change it during traversal. The returned snapshot, canonical JSON,
        and digest all describe that same captured value.
        """

        required = {"id", "source", "detail-type", "account", "region", "time", "resources", "detail"}
        if not isinstance(event, Mapping):
            raise ValueError("Original EventBridge envelope is incomplete.")
        try:
            has_required_fields = required.issubset(event)
        except (RuntimeError, TypeError, ValueError) as exc:
            raise ValueError("Original event could not be captured as a stable JSON value.") from exc
        if not has_required_fields:
            raise ValueError("Original EventBridge envelope is incomplete.")
        try:
            snapshot = copy.deepcopy(dict(event))
        except (RuntimeError, TypeError, ValueError) as exc:
            raise ValueError("Original event could not be captured as a stable JSON value.") from exc
        if not required.issubset(snapshot):
            raise ValueError("Original EventBridge envelope is incomplete.")
        if not isinstance(snapshot.get("resources"), list) or not isinstance(snapshot.get("detail"), Mapping):
            raise ValueError("Original EventBridge resources and detail have invalid types.")
        canonical = cls._jcs_canonicalize(snapshot)
        snapshot = json.loads(canonical)
        if (
            not isinstance(snapshot.get("id"), str)
            or not snapshot["id"].strip()
            or any(not isinstance(snapshot.get(name), str) or not snapshot[name].strip()
                   for name in ("source", "detail-type", "account", "region", "time"))
        ):
            raise ValueError("Original event identity fields are invalid.")
        detail = snapshot["detail"]
        evaluation = detail.get("newEvaluationResult")
        identifier = evaluation.get("evaluationResultIdentifier") if isinstance(evaluation, dict) else None
        qualifier = identifier.get("evaluationResultQualifier") if isinstance(identifier, dict) else None
        resource_type = qualifier.get("resourceType") if isinstance(qualifier, dict) else None
        resource_id = qualifier.get("resourceId") if isinstance(qualifier, dict) else None
        if resource_type != "AWS::S3::Bucket" or not isinstance(resource_id, str) or not resource_id.strip():
            raise ValueError("Original event does not identify a supported S3 bucket resource.")
        digest = sha256(canonical.encode("utf-8")).hexdigest()
        return snapshot, canonical, digest

    @classmethod
    def _build_proposal_context(
        cls,
        *,
        event_id: str,
        proposal_id: str,
        bucket_name: str,
        bucket_arn: str,
        account: str,
        region: str,
        action: str,
        execution_id: str,
        attempt_id: str,
        deadline: float,
        authorization: ProposalAuthorizationResult,
        environment: str,
        original_event_digest: str,
    ) -> ProposalContext:
        if not isinstance(authorization, ProposalAuthorizationResult):
            raise PermissionError("A trusted authorization result is required.")
        if not isinstance(authorization.policy_decision, str) or authorization.policy_decision != "ALLOW":
            raise ValueError("Proposal policy decision must be ALLOW.")
        if not isinstance(authorization.policy_version, str) or not authorization.policy_version.strip():
            raise ValueError("Proposal policy version is required.")
        if authorization.execution_mode != "DRY_RUN":
            raise PermissionError("Only DRY_RUN execution is enabled in this implementation stage.")
        required_parameters = {
            "BlockPublicAcls": True,
            "IgnorePublicAcls": True,
            "BlockPublicPolicy": True,
            "RestrictPublicBuckets": True,
        }
        parameters = authorization.action_parameters
        if (
            action != "BLOCK_PUBLIC_ACCESS_V1"
            or set(parameters) != set(required_parameters)
            or any(type(parameters[key]) is not bool or parameters[key] is not True
                   for key in required_parameters)
        ):
            raise ValueError("Proposal action parameters do not match the approved action.")

        canonical_value = {
            "schema": "iam03a-proposal-context-v1",
            "event_id": event_id,
            "proposal_id": proposal_id,
            "bucket_name": bucket_name,
            "bucket_arn": bucket_arn,
            "account": account,
            "region": region,
            "action": action,
            "execution_id": execution_id,
            "attempt_id": attempt_id,
            "environment": environment,
            "action_parameters": cls._canonical_context_value(parameters),
            "policy_decision": authorization.policy_decision,
            "policy_version": authorization.policy_version,
            "execution_mode": authorization.execution_mode,
            "original_event_digest": original_event_digest,
            # hex() provides an exact, stable representation of the deadline.
            "deadline_hex": float(deadline).hex(),
        }
        canonical_json = json.dumps(
            canonical_value,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        )
        digest = sha256(canonical_json.encode("utf-8")).hexdigest()
        return ProposalContext(canonical_json=canonical_json, digest=digest)

    def _set_transition_locked(
        self,
        event_id: str,
        record: EventRecord,
        new_status: EventStatus,
        **changes: Any,
    ) -> bool:
        if new_status not in self._ALLOWED_TRANSITIONS.get(record.status, set()):
            return False
        self._events[event_id] = replace(record, status=new_status, **changes)
        return True

    def claim_event(self, event_id: str) -> bool:
        """Claim an event using the legacy non-lease interface."""

        if not isinstance(event_id, str) or not event_id.strip():
            raise ValueError("Event ID must be a non-empty string.")

        with self._lock:
            if event_id in self._events:
                return False

            self._events[event_id] = EventRecord(
                status=EventStatus.IN_PROGRESS
            )
            return True

    def claim_event_with_lease(
        self,
        event_id: str,
        lease_seconds: float = 60,
    ) -> str | None:
        """Claim an event and assign a time-limited ownership token."""

        if not isinstance(event_id, str) or not event_id.strip():
            raise ValueError("Event ID must be a non-empty string.")

        if (
            isinstance(lease_seconds, bool)
            or not isinstance(lease_seconds, (int, float))
            or not math.isfinite(lease_seconds)
            or lease_seconds <= 0
        ):
            raise ValueError("Lease duration must be positive.")

        owner_token = uuid4().hex

        with self._lock:
            current_time = self._current_time()
            if event_id in self._events:
                return None

            self._events[event_id] = EventRecord(
                status=EventStatus.IN_PROGRESS,
                claimed_at=current_time,
                lease_expires_at=current_time + lease_seconds,
                owner_token=owner_token,
            )

            return owner_token

    def complete_event(self, event_id: str) -> None:
        """Complete only unleased legacy claims; leased claims require ownership."""

        with self._lock:
            record = self._events.get(event_id)

            if record is None or record.status != EventStatus.IN_PROGRESS:
                raise ValueError("Event has not been claimed.")
            if record.owner_token is not None or record.lease_expires_at is not None:
                raise PermissionError("Leased events require the owned completion API.")

            if not self._set_transition_locked(event_id, record, EventStatus.COMPLETED):
                raise PermissionError("Invalid event state transition.")


    def complete_event_owned(
        self,
        event_id: str,
        owner_token: str,
    ) -> None:
        """Complete an event only when the worker owns its active lease."""

        if type(owner_token) is not str or not owner_token:
            raise PermissionError("Invalid or expired event ownership.")

        with self._lock:
            current_time = self._current_time()
            record = self._events.get(event_id)

            if (
                record is None
                or record.status != EventStatus.IN_PROGRESS
                or type(record.owner_token) is not str
                or record.owner_token != owner_token
                or record.lease_expires_at is None
                or current_time >= record.lease_expires_at
            ):
                raise PermissionError(
                    "Invalid or expired event ownership."
                )

            if not self._set_transition_locked(event_id, record, EventStatus.COMPLETED):
                raise PermissionError("Invalid event state transition.")


    def fail_event(self, event_id: str) -> None:
        """Fail only unleased legacy claims; leased claims require ownership."""

        with self._lock:
            record = self._events.get(event_id)

            if record is None:
                raise ValueError("Event has not been claimed.")

            if record.owner_token is not None or record.lease_expires_at is not None:
                raise PermissionError("Leased events require the owned failure API.")

            if record.status != EventStatus.IN_PROGRESS or not self._set_transition_locked(
                event_id, record, EventStatus.FAILED
            ):
                raise PermissionError("Invalid event state transition.")
    def fail_event_owned(
        self,
        event_id: str,
        owner_token: str,
    ) -> None:
        """Mark an event failed only when the worker owns its active lease."""

        if type(owner_token) is not str or not owner_token:
            raise PermissionError("Invalid or expired event ownership.")

        with self._lock:
            current_time = self._current_time()
            record = self._events.get(event_id)

            if (
                record is None
                or record.status != EventStatus.IN_PROGRESS
                or type(record.owner_token) is not str
                or record.owner_token != owner_token
                or record.lease_expires_at is None
                or current_time >= record.lease_expires_at
            ):
                raise PermissionError(
                    "Invalid or expired event ownership."
                )

            if not self._set_transition_locked(event_id, record, EventStatus.FAILED):
                raise PermissionError("Invalid event state transition.")


    def recover_stale_event(
        self,
        event_id: str,
        lease_seconds: float = 60,
    ) -> str | None:
        """Atomically replace ownership of an expired event."""

        if (
            isinstance(lease_seconds, bool)
            or not isinstance(lease_seconds, (int, float))
            or not math.isfinite(lease_seconds)
            or lease_seconds <= 0
        ):
            raise ValueError("Lease duration must be positive.")

        with self._lock:
            current_time = self._current_time()
            record = self._events.get(event_id)

            if (
                record is None
                or record.status != EventStatus.IN_PROGRESS
                or record.lease_expires_at is None
                or current_time <= record.lease_expires_at
            ):
                return None

            new_token = uuid4().hex

            self._events[event_id] = EventRecord(
                status=EventStatus.IN_PROGRESS,
                claimed_at=current_time,
                lease_expires_at=current_time + lease_seconds,
                owner_token=new_token,
            )

            return new_token

    def get_status(self, event_id: str):
        """Return the current processing status."""

        with self._lock:
            record = self._events.get(event_id)
            return record.status if record else None

    def reset_event(self, event_id: str) -> bool:
        """Remove a failed event to permit a new claim.

        Rejection and expiration records are preserved and are NOT removed
        by this method, ensuring approval history is never erased.
        """

        with self._lock:
            record = self._events.get(event_id)

            if (
                record is None
                or record.status != EventStatus.FAILED
                or record.proposal_id is not None
                or any(event_id == bound_event_id for bound_event_id in self._proposals.values())
            ):
                return False

            del self._events[event_id]
            return True

    def create_approval_proposal(
        self,
        event_owner_token: str,
        original_event: Mapping[str, Any],
        deadline_seconds: float = 300.0,
    ) -> dict[str, Any] | None:
        """Create a proposal only from a configured trusted authorization provider.

        The caller must provide an exclusively owned event envelope and must
        not mutate it during this call. The provider owns event validation, exact approved-bucket resolution,
        policy evaluation, and trusted execution-context derivation. There is
        intentionally no caller-supplied bucket, policy, or execution field.
        Without a trusted composition-root provider this method fails closed.
        """

        if type(event_owner_token) is not str or not event_owner_token.strip():
            raise ValueError("Event owner token must be a non-empty string.")

        if type(deadline_seconds) not in (int, float):
            raise ValueError("Approval deadline must be positive.")
        try:
            deadline_seconds = float(deadline_seconds)
        except OverflowError as exc:
            raise ValueError("Approval deadline must be finite.") from exc
        if not math.isfinite(deadline_seconds) or deadline_seconds <= 0:
            raise ValueError("Approval deadline must be positive and finite.")

        if self._authorization_provider is None:
            raise PermissionError("Trusted Authorization and Claim provider is not configured.")

        event_snapshot, original_event_canonical, original_event_digest = (
            self._snapshot_original_event(original_event)
        )
        event_id = event_snapshot["id"]
        resource_id = self._event_resource_id(event_snapshot)
        provided_authorization = self._authorization_provider.authorize(copy.deepcopy(event_snapshot))
        if not isinstance(provided_authorization, ProposalAuthorizationResult):
            raise PermissionError("Trusted authorization provider did not authorize the proposal.")
        # Detach every field used later from provider-owned state. This copy
        # does not make an untrusted provider trusted; provider selection is a
        # trusted composition-root responsibility.
        try:
            authorization_fields = (
                provided_authorization.event_id,
                provided_authorization.account,
                provided_authorization.region,
                provided_authorization.resource_id,
                provided_authorization.bucket_name,
                provided_authorization.bucket_arn,
                provided_authorization.action,
                dict(provided_authorization.action_parameters),
                provided_authorization.policy_decision,
                provided_authorization.policy_version,
                provided_authorization.execution_id,
                provided_authorization.attempt_id,
                provided_authorization.execution_mode,
            )
            if any(
                type(value) is not str
                for index, value in enumerate(authorization_fields)
                if index != 7
            ):
                raise ValueError("Authorization result fields must be immutable strings.")
            authorization = ProposalAuthorizationResult(*authorization_fields)
        except (AttributeError, TypeError, ValueError, RuntimeError) as exc:
            raise PermissionError("Authorization result could not be safely snapshotted.") from exc
        if (
            authorization.event_id != event_id
            or authorization.account != event_snapshot["account"]
            or authorization.region != event_snapshot["region"]
            or authorization.resource_id != resource_id
            or authorization.bucket_name != resource_id
        ):
            raise PermissionError("Authorization result does not match the original event resource.")
        for label, value in (
            ("bucket name", authorization.bucket_name),
            ("bucket ARN", authorization.bucket_arn),
            ("account", authorization.account),
            ("region", authorization.region),
            ("action", authorization.action),
            ("execution ID", authorization.execution_id),
            ("attempt ID", authorization.attempt_id),
        ):
            if not isinstance(value, str) or not value.strip():
                raise ValueError(f"{label.capitalize()} must be a non-empty string.")
        arn_parts = authorization.bucket_arn.split(":", 5)
        if (
            len(arn_parts) != 6
            or arn_parts[0] != "arn"
            or not arn_parts[1]
            or arn_parts[2] != "s3"
            or arn_parts[3] != ""
            or arn_parts[4] != ""
            or arn_parts[5] != authorization.bucket_name
        ):
            raise ValueError("Trusted bucket ARN does not match its bucket name.")
        if authorization.policy_decision != "ALLOW":
            raise PermissionError("Trusted policy did not allow remediation.")

        proposal_id = uuid4().hex

        with self._lock:
            current_time = self._current_time()
            if self._trusted_environment is None:
                raise ValueError("Trusted deployment environment is not configured.")
            deadline = current_time + deadline_seconds
            if not math.isfinite(deadline):
                raise ValueError("Approval deadline must be finite.")
            record = self._events.get(event_id)

            if (
                record is None
                or record.status != EventStatus.IN_PROGRESS
                or type(record.owner_token) is not str
                or record.owner_token != event_owner_token
                or record.lease_expires_at is None
                or current_time >= record.lease_expires_at
                or EventStatus.PENDING_APPROVAL
                not in self._ALLOWED_TRANSITIONS.get(record.status, set())
            ):
                return None

            existing_lock = self._bucket_locks.get(authorization.bucket_name)
            if existing_lock is not None:
                if not self._reservation_lock_fields_valid(existing_lock):
                    return None
                if current_time <= existing_lock.deadline:
                    return None

            proposal_context = self._build_proposal_context(
                event_id=event_id,
                proposal_id=proposal_id,
                bucket_name=authorization.bucket_name,
                bucket_arn=authorization.bucket_arn,
                account=authorization.account,
                region=authorization.region,
                action=authorization.action,
                execution_id=authorization.execution_id,
                attempt_id=authorization.attempt_id,
                deadline=deadline,
                authorization=authorization,
                environment=self._trusted_environment,
                original_event_digest=original_event_digest,
            )

            generation = 1 if existing_lock is None else existing_lock.generation + 1
            lock_owner_token = uuid4().hex

            new_lock = BucketLockRecord(
                generation=generation,
                owner_token=lock_owner_token,
                deadline=deadline,
                proposal_id=proposal_id,
            )

            transitioned = replace(
                record,
                status=EventStatus.PENDING_APPROVAL,
                proposal_id=proposal_id,
                approval_deadline=deadline,
                bucket_lock_generation=generation,
                bucket_lock_owner_token=lock_owner_token,
                bucket_name=authorization.bucket_name,
                bucket_arn=authorization.bucket_arn,
                account=authorization.account,
                region=authorization.region,
                action=authorization.action,
                execution_id=authorization.execution_id,
                attempt_id=authorization.attempt_id,
                grant_consumed=False,
                proposal_context=proposal_context,
                original_event_digest=original_event_digest,
                decision_intent_id=None,
                expiry_intent_id=None,
                pending_decision=None,
            )
            self._bucket_locks[authorization.bucket_name] = new_lock
            self._proposals[proposal_id] = event_id
            self._events[event_id] = transitioned

            return {
                "proposal_id": proposal_id,
                "bucket_lock_generation": generation,
                "deadline": deadline,
                "bucket_name": authorization.bucket_name,
                "context_digest": proposal_context.digest,
                "original_event_digest": original_event_digest,
            }

    @staticmethod
    def _event_resource_id(event_snapshot: Mapping[str, Any]) -> str:
        detail = event_snapshot["detail"]
        evaluation = detail.get("newEvaluationResult")
        identifier = evaluation.get("evaluationResultIdentifier") if isinstance(evaluation, dict) else None
        qualifier = identifier.get("evaluationResultQualifier") if isinstance(identifier, dict) else None
        resource_type = qualifier.get("resourceType") if isinstance(qualifier, dict) else None
        resource_id = qualifier.get("resourceId") if isinstance(qualifier, dict) else None
        if resource_type != "AWS::S3::Bucket" or not isinstance(resource_id, str) or not resource_id.strip():
            raise ValueError("Original event does not identify a supported S3 bucket resource.")
        return resource_id

    def get_proposal_context(self, proposal_id: str) -> ProposalContext | None:
        """Return the immutable context snapshot for a proposal."""

        with self._lock:
            event_id = self._proposals.get(proposal_id)
            if event_id is None:
                return None
            record = self._events.get(event_id)
            return record.proposal_context if record is not None else None

    def approve_proposal(
        self,
        proposal_id: str,
        approver_identity: str,
    ) -> str | None:
        """Deprecated direct approval API; it never changes state or mints grants.

        Approval decisions must use the later audit-gated coordinator. The
        identity string is not authentication and is intentionally ignored.
        """

        warnings.warn(
            "approve_proposal is deprecated and fails closed; reserve an audited decision intent instead.",
            DeprecationWarning,
            stacklevel=2,
        )
        return None

    def reject_proposal(
        self,
        proposal_id: str,
        approver_identity: str,
    ) -> bool:
        """Deprecated direct rejection API; it never changes state or releases locks."""

        warnings.warn(
            "reject_proposal is deprecated and fails closed; reserve an audited decision intent instead.",
            DeprecationWarning,
            stacklevel=2,
        )
        return False

    def expire_approval(
        self,
        proposal_id: str,
    ) -> bool:
        """Deprecated direct expiry API; it never changes state or releases locks."""

        warnings.warn(
            "expire_approval is deprecated and fails closed; reserve an audited expiry intent instead.",
            DeprecationWarning,
            stacklevel=2,
        )
        return False

    def begin_approval_decision(
        self,
        proposal_id: str,
        request_idempotency_key: str,
    ) -> DecisionIntent | None:
        """Atomically reserve an approval intent without approving or minting a grant."""

        return self._begin_decision_intent(
            proposal_id, DecisionType.APPROVE, request_idempotency_key
        )

    def begin_rejection_decision(
        self,
        proposal_id: str,
        request_idempotency_key: str,
    ) -> DecisionIntent | None:
        """Atomically reserve a rejection intent without terminalizing the proposal."""

        return self._begin_decision_intent(
            proposal_id, DecisionType.REJECT, request_idempotency_key
        )

    def _begin_decision_intent(
        self,
        proposal_id: str,
        decision: DecisionType,
        request_idempotency_key: str,
    ) -> DecisionIntent | None:
        if type(proposal_id) is not str or not proposal_id:
            raise ValueError("Proposal ID must be a non-empty string.")
        if not isinstance(request_idempotency_key, str) or not request_idempotency_key.strip():
            raise ValueError("Decision request idempotency key is required.")
        target_status = (
            EventStatus.APPROVAL_AUDIT_PENDING
            if decision == DecisionType.APPROVE
            else EventStatus.REJECTION_AUDIT_PENDING
        )

        with self._lock:
            current_time = self._current_time()
            existing_request = self._decision_requests.get(request_idempotency_key)
            if existing_request is not None:
                existing_proposal_id, existing_decision, stored_intent = existing_request
                if existing_proposal_id != proposal_id or existing_decision != decision:
                    raise ValueError("Decision request key was reused with conflicting data.")
                return stored_intent.intent

            event_id = self._proposals.get(proposal_id)
            record = self._events.get(event_id) if event_id is not None else None
            if (
                record is None
                or record.status != EventStatus.PENDING_APPROVAL
                or not self._reservation_record_fields_valid(record)
                or record.approval_deadline is None
                or current_time >= record.approval_deadline
                or target_status not in self._ALLOWED_TRANSITIONS.get(record.status, set())
            ):
                return None

            lock = self._bucket_locks.get(record.bucket_name)
            if not self._reservation_matches(record, proposal_id, lock, current_time):
                return None

            intent = DecisionIntent(
                intent_id=uuid4().hex,
                proposal_id=proposal_id,
                event_id=event_id,
                decision=decision,
                bucket_name=record.bucket_name,
                generation=record.bucket_lock_generation,
                deadline=record.approval_deadline,
                created_at=current_time,
                request_idempotency_key=request_idempotency_key,
            )
            stored_intent = _StoredDecisionIntent(
                intent=intent,
                owner_token=record.bucket_lock_owner_token,
            )
            self._events[event_id] = replace(
                record,
                status=target_status,
                decision_intent_id=intent.intent_id,
                pending_decision=decision,
            )
            self._decision_intents[intent.intent_id] = stored_intent
            self._decision_requests[request_idempotency_key] = (
                proposal_id, decision, stored_intent
            )
            return intent

    def begin_expiry_decision(
        self,
        proposal_id: str,
        request_idempotency_key: str,
    ) -> DecisionIntent | None:
        """Reserve an expiry intent; audit/finalization is intentionally deferred.

        If an approval or rejection audit intent is already pending, the
        corresponding ``*_EXPIRED_PENDING`` state is recorded while keeping
        that original intent intact. No terminal state or lock release occurs.
        """

        if type(proposal_id) is not str or not proposal_id:
            raise ValueError("Proposal ID must be a non-empty string.")
        if not isinstance(request_idempotency_key, str) or not request_idempotency_key.strip():
            raise ValueError("Decision request idempotency key is required.")
        with self._lock:
            current_time = self._current_time()
            existing_request = self._decision_requests.get(request_idempotency_key)
            if existing_request is not None:
                existing_proposal_id, existing_decision, stored_intent = existing_request
                if existing_proposal_id != proposal_id or existing_decision != DecisionType.EXPIRE:
                    raise ValueError("Decision request key was reused with conflicting data.")
                return stored_intent.intent

            event_id = self._proposals.get(proposal_id)
            record = self._events.get(event_id) if event_id is not None else None
            if (
                record is None
                or not self._reservation_record_fields_valid(record)
                or type(record.proposal_id) is not str
                or record.proposal_id != proposal_id
                or current_time < record.approval_deadline
            ):
                return None

            # Expiry is valid at the deadline, so unlike decision reservation
            # this checks reservation identity without requiring a live lease.
            # A takeover replaces these identifiers and fences the old proposal.
            lock = self._bucket_locks.get(record.bucket_name)
            if not self._reservation_identity_matches(record, proposal_id, lock):
                return None

            if record.status == EventStatus.APPROVAL_AUDIT_PENDING:
                target = EventStatus.APPROVAL_AUDIT_EXPIRED_PENDING
            elif record.status == EventStatus.REJECTION_AUDIT_PENDING:
                target = EventStatus.REJECTION_AUDIT_EXPIRED_PENDING
            elif record.status == EventStatus.PENDING_APPROVAL:
                target = EventStatus.EXPIRY_AUDIT_PENDING
            else:
                return None

            if target not in self._ALLOWED_TRANSITIONS.get(record.status, set()):
                return None

            intent = DecisionIntent(
                intent_id=uuid4().hex,
                proposal_id=proposal_id,
                event_id=event_id,
                decision=DecisionType.EXPIRE,
                bucket_name=record.bucket_name,
                generation=record.bucket_lock_generation,
                deadline=record.approval_deadline,
                created_at=current_time,
                request_idempotency_key=request_idempotency_key,
            )
            stored_intent = _StoredDecisionIntent(
                intent=intent,
                owner_token=record.bucket_lock_owner_token,
            )
            changes: dict[str, Any] = {"expiry_intent_id": intent.intent_id}
            # Do not replace the original decision intent when its audit is pending.
            if record.status == EventStatus.PENDING_APPROVAL:
                changes.update(
                    decision_intent_id=intent.intent_id,
                    pending_decision=DecisionType.EXPIRE,
                )
            self._events[event_id] = replace(record, status=target, **changes)
            self._decision_intents[intent.intent_id] = stored_intent
            self._decision_requests[request_idempotency_key] = (
                proposal_id, DecisionType.EXPIRE, stored_intent
            )
            return intent

    def get_decision_intent(self, intent_id: str) -> DecisionIntent | None:
        """Return an immutable decision-intent snapshot."""

        with self._lock:
            stored_intent = self._decision_intents.get(intent_id)
            return stored_intent.intent if stored_intent is not None else None

    def is_approval_valid(
        self,
        proposal_id: str,
    ) -> bool:
        """Return True if the proposal is APPROVED and not expired."""

        with self._lock:
            current_time = self._current_time()
            event_id = self._proposals.get(proposal_id)
            if event_id is None:
                return False

            record = self._events.get(event_id)
            return bool(
                record is not None
                and record.status == EventStatus.APPROVED
                and record.approval_deadline is not None
                and current_time < record.approval_deadline
            )

    @staticmethod
    def _reservation_record_fields_valid(record: EventRecord) -> bool:
        """Check stored reservation identity fields before using them."""

        return bool(
            type(record) is EventRecord
            and type(record.proposal_id) is str
            and bool(record.proposal_id)
            and type(record.bucket_name) is str
            and bool(record.bucket_name)
            and type(record.bucket_lock_owner_token) is str
            and bool(record.bucket_lock_owner_token)
            and type(record.bucket_lock_generation) is int
            and record.bucket_lock_generation > 0
            and type(record.approval_deadline) is float
            and math.isfinite(record.approval_deadline)
        )

    @staticmethod
    def _reservation_lock_fields_valid(lock: BucketLockRecord | None) -> bool:
        """Reject malformed lock records before comparing their fields."""

        return bool(
            type(lock) is BucketLockRecord
            and type(lock.proposal_id) is str
            and bool(lock.proposal_id)
            and type(lock.owner_token) is str
            and bool(lock.owner_token)
            and type(lock.generation) is int
            and lock.generation > 0
            and type(lock.deadline) is float
            and math.isfinite(lock.deadline)
        )

    @classmethod
    def _reservation_identity_matches(
        cls,
        record: EventRecord,
        proposal_id: str,
        lock: BucketLockRecord | None,
    ) -> bool:
        return bool(
            type(proposal_id) is str
            and cls._reservation_record_fields_valid(record)
            and cls._reservation_lock_fields_valid(lock)
            and record.proposal_id == proposal_id
            and lock.proposal_id == proposal_id
            and lock.owner_token == record.bucket_lock_owner_token
            and lock.generation == record.bucket_lock_generation
            and lock.deadline == record.approval_deadline
        )

    @classmethod
    def _reservation_matches(
        cls,
        record: EventRecord,
        proposal_id: str,
        lock: BucketLockRecord | None,
        current_time: float,
    ) -> bool:
        return bool(
            cls._reservation_identity_matches(record, proposal_id, lock)
            and type(current_time) is float
            and current_time < lock.deadline
        )

    @staticmethod
    def _mark_grant_consumed(record: EventRecord) -> EventRecord:
        """Return a consumed copy without dropping immutable proposal metadata."""

        return replace(record, grant_consumed=True)

    def consume_approval_grant(
        self,
        proposal_id: str,
        grant_token: str,
        bucket_name: str,
    ) -> bool:
        """Atomically consume a one-use approval grant.

        Returns True if the grant was valid, unexpired, and not already
        consumed. After consumption, the grant cannot be used again.
        """

        # Reject subclasses before they can participate in comparisons or
        # truth-value checks for any authorization-bound identifier.
        if type(proposal_id) is not str or not proposal_id:
            return False
        if type(bucket_name) is not str or not bucket_name:
            return False
        if type(grant_token) is not str or not grant_token:
            return False

        with self._lock:
            current_time = self._current_time()
            event_id = self._proposals.get(proposal_id)
            if event_id is None:
                return False

            record = self._events.get(event_id)
            if (
                record is None
                or record.status != EventStatus.APPROVED
                or type(record.proposal_id) is not str
                or record.proposal_id != proposal_id
                or type(record.grant_token) is not str
                or record.grant_token != grant_token
                or type(record.approval_deadline) is not float
                or not math.isfinite(record.approval_deadline)
                or current_time >= record.approval_deadline
                or record.grant_consumed
                or type(record.bucket_name) is not str
                or record.bucket_name != bucket_name
            ):
                return False

            lock = self._bucket_locks.get(record.bucket_name or "")
            if not self._reservation_matches(record, proposal_id, lock, current_time):
                return False

            self._events[event_id] = self._mark_grant_consumed(record)

            return True

    def _do_release_bucket_lock(
        self,
        bucket_name: str,
        owner_token: str,
        generation: int,
        proposal_id: str,
    ) -> bool:
        """Release a bucket lock assuming the store lock is already held.

        Returns True if the lock was released, False if the lock does not
        exist or the owner/generation do not match.

        This helper is safe to call from within an existing
        ``with self._lock:`` section after an audited rejection/expiry has
        terminalized the matching proposal. It does not re-enter the lock.
        """

        if (
            type(bucket_name) is not str
            or not bucket_name
            or type(owner_token) is not str
            or not owner_token
            or type(generation) is not int
            or generation <= 0
            or type(proposal_id) is not str
            or not proposal_id
        ):
            return False

        lock = self._bucket_locks.get(bucket_name)
        event_id = self._proposals.get(proposal_id)
        record = self._events.get(event_id) if event_id is not None else None

        if (
            not self._reservation_lock_fields_valid(lock)
            or lock.proposal_id != proposal_id
            or lock.owner_token != owner_token
            or lock.generation != generation
            or record is None
            or not self._reservation_record_fields_valid(record)
            or record.proposal_id != proposal_id
            or record.bucket_name != bucket_name
            or record.bucket_lock_owner_token != owner_token
            or record.bucket_lock_generation != generation
            or record.status not in {EventStatus.REJECTED, EventStatus.EXPIRED}
        ):
            return False

        del self._bucket_locks[bucket_name]
        return True

    def _release_bucket_lock_internal(
        self,
        bucket_name: str | None,
        owner_token: str | None,
        generation: int | None,
        proposal_id: str | None,
    ) -> bool:
        """Conditionally release only a terminalized reservation."""

        if (
            bucket_name is None
            or owner_token is None
            or generation is None
            or proposal_id is None
        ):
            return False

        with self._lock:
            return self._do_release_bucket_lock(
                bucket_name, owner_token, generation, proposal_id
            )

    def get_event_for_proposal(
        self,
        proposal_id: str,
    ) -> ProposalStatus | None:
        """Return proposal state without exposing owner or grant tokens."""

        with self._lock:
            event_id = self._proposals.get(proposal_id)
            if event_id is None:
                return None
            record = self._events.get(event_id)
            if record is None:
                return None
            return ProposalStatus(
                event_id=event_id,
                status=record.status,
                proposal_id=record.proposal_id,
                approval_deadline=record.approval_deadline,
                bucket_name=record.bucket_name,
                bucket_lock_generation=record.bucket_lock_generation,
                proposal_context=record.proposal_context,
                original_event_digest=record.original_event_digest,
                decision_intent_id=record.decision_intent_id,
                expiry_intent_id=record.expiry_intent_id,
                pending_decision=record.pending_decision,
                grant_issued=record.grant_token is not None,
                grant_consumed=record.grant_consumed,
            )

    def get_reservation_status(
        self,
        bucket_name: str,
    ) -> ReservationStatus | None:
        """Inspect a reservation without disclosing its owner token."""

        if type(bucket_name) is not str or not bucket_name:
            return None

        with self._lock:
            lock = self._bucket_locks.get(bucket_name)
            if not self._reservation_lock_fields_valid(lock):
                return None
            current_time = self._current_time()
            return ReservationStatus(
                bucket_name=bucket_name,
                proposal_id=lock.proposal_id,
                generation=lock.generation,
                deadline=lock.deadline,
                is_live=current_time < lock.deadline,
                takeover_eligible=current_time > lock.deadline,
            )

    def get_bucket_lock(
        self,
        bucket_name: str,
    ) -> ReservationStatus | None:
        """Compatibility alias returning sanitized reservation status."""

        return self.get_reservation_status(bucket_name)
