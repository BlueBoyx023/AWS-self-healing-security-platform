
from __future__ import annotations

import json
import re
import sys

from datetime import date, datetime
from pathlib import Path
from urllib.parse import unquote, urlparse

if __package__:
    from .json_utils import DuplicateJSONKeyError, load_json_file as load_json
else:
    from json_utils import DuplicateJSONKeyError, load_json_file as load_json


PROJECT_ROOT = Path(__file__).resolve().parents[1]

STATUS_FILE = PROJECT_ROOT / "documentation" / "project_status.json"
TEST_RESULTS_FILE = PROJECT_ROOT / "documentation" / "test_results.json"
INVENTORY_FILE = (
    PROJECT_ROOT / "docs" / "generated" / "documentation_inventory.md"
)

REQUIRED_FILES = [
    "README.md",
    "PROJECT_STATUS.md",
    "docs/README.md",
    "docs/RESUME_CHECKPOINT.md",
    "docs/security-design.md",
    "docs/threat-model.md",
    "docs/devdoc-security.md",
    "tests/README.md",
    "tests/test_plan.md",
]

ERRORS: list[str] = []
WARNINGS: list[str] = []

REQUIRED_CAPABILITY_IDS = {
    "approval_workflow",
    "audit_logger",
    "devdoc",
    "documentation_tools",
    "error_handler",
    "event_validator",
    "idempotency",
    "lease_processing",
    "metrics",
    "orchestrator",
    "policy_engine",
    "s3_remediation",
    "stale_event_recovery",
    "verification_engine",
}

REQUIRED_PRODUCTION_REQUIREMENT_IDS = {
    "automated_escalation",
    "durable_distributed_idempotency",
    "human_approval_workflow",
    "iam_least_privilege",
    "lease_renewal",
    "live_aws_integration",
    "tamper_resistant_audit_storage",
    "terraform_deployment",
}

CAPABILITY_FACT_FIELDS = {
    "policy_engine": {"authorization_boundary"},
    "idempotency": {"state_persistence"},
    "approval_workflow": {
        "authenticated_human_approval",
        "audit_confirmed_grant_issuance",
        "durable_approval_state",
        "distributed_coordination",
    },
    "s3_remediation": {"live_execution"},
}

EVIDENCE_SCOPES_BY_CAPABILITY = {
    "approval_workflow": {"module_tests", "workflow_integration"},
    "audit_logger": {"module_tests", "workflow_integration"},
    "devdoc": {"devdoc_only"},
    "documentation_tools": {"module_tests", "workflow_integration"},
    "error_handler": {"module_tests", "workflow_integration"},
    "event_validator": {"module_tests", "workflow_integration"},
    "idempotency": {"module_tests", "workflow_integration"},
    "lease_processing": {"module_tests", "workflow_integration"},
    "metrics": {"module_tests", "workflow_integration"},
    "orchestrator": {"module_tests", "workflow_integration"},
    "policy_engine": {"module_tests", "workflow_integration", "iam_authorization"},
    "s3_remediation": {"module_tests", "workflow_integration", "live_aws"},
    "stale_event_recovery": {"module_tests", "workflow_integration"},
    "verification_engine": {"module_tests", "workflow_integration", "live_aws"},
}

EVIDENCE_SOURCE_BY_SCOPE = {
    "devdoc_only": "devdoc",
    "module_tests": "unit_test",
    "workflow_integration": "workflow",
    "iam_authorization": "iam",
    "live_aws": "live_aws",
}

PERMITTED_EXECUTION_STATES = {
    ("implemented", "integrated", "reachable"),
    ("implemented", "integrated", "partially_reachable"),
    ("implemented", "partial", "reachable"),
    ("implemented", "partial", "partially_reachable"),
    ("implemented", "partial", "blocked"),
    ("implemented", "not_integrated", "blocked"),
    ("implemented", "blocked", "blocked"),
    ("implemented", "not_applicable", "not_applicable"),
    ("partial", "integrated", "reachable"),
    ("partial", "integrated", "partially_reachable"),
    ("partial", "partial", "reachable"),
    ("partial", "partial", "partially_reachable"),
    ("partial", "partial", "blocked"),
    ("partial", "not_integrated", "blocked"),
    ("partial", "blocked", "blocked"),
    ("partial", "not_applicable", "not_applicable"),
    ("not_implemented", "not_integrated", "blocked"),
    ("not_implemented", "blocked", "blocked"),
    ("not_implemented", "not_applicable", "not_applicable"),
}


def check_file(path: Path, description: str) -> None:
    """Verify that a required file exists."""

    if not path.is_file():
        try:
            display_path = path.relative_to(PROJECT_ROOT)
        except ValueError:
            display_path = path

        ERRORS.append(f"{description} missing: {display_path}")


def load_json_file(path: Path, description: str) -> dict | None:
    """Load a JSON object and report parsing errors."""

    try:
        data = load_json(path)

        if not isinstance(data, dict):
            ERRORS.append(f"{description} must contain a JSON object.")
            return None

        return data

    except DuplicateJSONKeyError as error:
        ERRORS.append(f"{description} JSON error: {error}")

    except json.JSONDecodeError as error:
        ERRORS.append(f"{description} JSON error: {error}")

    except OSError as error:
        ERRORS.append(f"Unable to read {description}: {error}")

    return None


def parse_iso_date(value: object, description: str) -> date | None:
    """Validate and parse an ISO 8601 calendar date."""

    if not isinstance(value, str):
        ERRORS.append(f"{description} must be an ISO date string.")
        return None

    try:
        return date.fromisoformat(value)

    except ValueError:
        ERRORS.append(f"{description} is not a valid ISO date: {value}")
        return None


def parse_iso_datetime(
    value: object,
    description: str,
) -> datetime | None:
    """Validate an ISO 8601 timestamp with an explicit timezone."""

    if not isinstance(value, str):
        ERRORS.append(f"{description} must be an ISO timestamp string.")
        return None

    try:
        parsed = datetime.fromisoformat(
            value.replace("Z", "+00:00")
        )

        if parsed.tzinfo is None or parsed.utcoffset() is None:
            ERRORS.append(
                f"{description} must include a timezone."
            )
            return None

        return parsed

    except ValueError:
        ERRORS.append(
            f"{description} is not a valid ISO timestamp: {value}"
        )
        return None


def is_non_negative_integer(value: object) -> bool:
    """Return whether a value is a non-negative integer."""

    return (
        isinstance(value, int)
        and not isinstance(value, bool)
        and value >= 0
    )


def _has_exact_keys(value: dict, expected: set[str]) -> bool:
    return set(value) == expected


def _is_non_empty_string(value: object) -> bool:
    return type(value) is str and bool(value.strip())


def _is_enum(value: object, allowed: set[str]) -> bool:
    return type(value) is str and value in allowed


def _validate_capability_assessment(data: dict) -> None:
    """Validate the canonical schema 1.1 capability assessment."""

    assessment = data.get("capability_assessment")
    expected_assessment_keys = {
        "legacy_status_semantics",
        "legacy_component_id_mapping",
        "capabilities",
        "evidence_provenance_policy",
        "production_gates",
        "production_readiness",
    }

    if not isinstance(assessment, dict):
        ERRORS.append(
            "Schema 1.1 capability_assessment must be an object."
        )
        return

    if not _has_exact_keys(assessment, expected_assessment_keys):
        ERRORS.append(
            "Schema 1.1 capability_assessment has missing or unsupported fields."
        )

    semantics = assessment.get("legacy_status_semantics")
    expected_semantics = {
        "implemented": "The module or control exists; this does not establish workflow integration, effectiveness, or production readiness.",
        "implemented_local_review_workflow": "A local review workflow exists; this does not establish authenticated approval or production integration.",
        "implemented_and_locally_tested": "The module or control exists and has local test evidence; this does not establish workflow integration or production readiness.",
        "pending": "The requirement is incomplete.",
    }

    if semantics != expected_semantics:
        ERRORS.append(
            "Schema 1.1 legacy_status_semantics does not match the defined mappings."
        )

    expected_legacy_id_mapping = {
        "canonical_only_ids": ["approval_workflow"],
        "legacy_components_cover_other_required_capabilities": True,
    }
    if assessment.get("legacy_component_id_mapping") != expected_legacy_id_mapping:
        ERRORS.append(
            "Schema 1.1 legacy component ID mapping is invalid."
        )

    expected_provenance_policy = {
        "record_status": "declared_unverified",
        "independent_verification": "not_performed_by_schema_validator",
    }
    if assessment.get("evidence_provenance_policy") != expected_provenance_policy:
        ERRORS.append(
            "Schema 1.1 evidence_provenance_policy must distinguish declared metadata from independent verification."
        )

    legacy_statuses = set()
    for section in ("components", "security_controls", "production_requirements"):
        entries = data.get(section)
        if isinstance(entries, list):
            for entry in entries:
                if isinstance(entry, dict) and type(entry.get("status")) is str:
                    legacy_statuses.add(entry["status"])

    if legacy_statuses - set(expected_semantics):
        ERRORS.append(
            "Schema 1.1 contains a legacy status without explicit semantics."
        )

    capabilities = assessment.get("capabilities")
    expected_capability_keys = {
        "id",
        "implementation_status",
        "workflow_integration_status",
        "reachability",
        "facts",
        "verification_evidence",
        "blockers",
        "limitations",
    }
    implementation_values = {"implemented", "partial", "not_implemented"}
    integration_values = {
        "integrated", "partial", "not_integrated", "blocked", "not_applicable"
    }
    reachability_values = {"reachable", "partially_reachable", "blocked", "not_applicable"}
    capability_ids = set()
    evidence_ids = set()
    evidence_artifact_hashes = set()

    if type(capabilities) is not list:
        ERRORS.append("Schema 1.1 capabilities must be a list.")
        capabilities = []

    for index, capability in enumerate(capabilities):
        prefix = f"Schema 1.1 capability at index {index}"
        if not isinstance(capability, dict):
            ERRORS.append(f"{prefix} must be an object.")
            continue
        if not _has_exact_keys(capability, expected_capability_keys):
            ERRORS.append(f"{prefix} has missing or unsupported fields.")

        capability_id = capability.get("id")
        if not _is_non_empty_string(capability_id):
            ERRORS.append(f"{prefix} id must be a non-empty string.")
        elif capability_id in capability_ids:
            ERRORS.append(f"Duplicate schema 1.1 capability id: {capability_id}")
        else:
            capability_ids.add(capability_id)

        implementation = capability.get("implementation_status")
        integration = capability.get("workflow_integration_status")
        reachability = capability.get("reachability")
        if not _is_enum(implementation, implementation_values):
            ERRORS.append(f"{prefix} has an invalid implementation_status.")
        if not _is_enum(integration, integration_values):
            ERRORS.append(f"{prefix} has an invalid workflow_integration_status.")
        if not _is_enum(reachability, reachability_values):
            ERRORS.append(f"{prefix} has an invalid reachability value.")
        state_values_valid = (
            _is_enum(implementation, implementation_values)
            and _is_enum(integration, integration_values)
            and _is_enum(reachability, reachability_values)
        )
        if state_values_valid and (
            implementation, integration, reachability
        ) not in PERMITTED_EXECUTION_STATES:
            ERRORS.append(
                f"{prefix} has an invalid implementation/integration/reachability combination."
            )

        facts = capability.get("facts")
        if not isinstance(facts, dict):
            ERRORS.append(f"{prefix} facts must be an object.")
            facts = {}
        expected_fact_fields = (
            CAPABILITY_FACT_FIELDS.get(capability_id, set())
            if type(capability_id) is str
            else set()
        )
        if set(facts) != expected_fact_fields:
            ERRORS.append(f"{prefix} facts have missing or unsupported fields.")
        allowed_fact_values = {
            "authorization_boundary": {
                "caller_supplied_bucket_allowlist", "trusted_iam_boundary"
            },
            "state_persistence": {"process_local", "durable"},
            "authenticated_human_approval": {"not_implemented", "implemented"},
            "audit_confirmed_grant_issuance": {"not_implemented", "implemented"},
            "durable_approval_state": {"not_implemented", "implemented"},
            "distributed_coordination": {"not_implemented", "implemented"},
            "live_execution": {"disabled", "enabled"},
        }
        for fact_name, fact_value in facts.items():
            allowed_values = allowed_fact_values.get(fact_name)
            if allowed_values is None or not _is_enum(fact_value, allowed_values):
                ERRORS.append(f"{prefix} fact {fact_name} has an invalid value.")

        blockers = capability.get("blockers")
        if type(blockers) is not list or any(
            not _is_non_empty_string(item) for item in blockers
        ):
            ERRORS.append(f"{prefix} blockers must be a list of non-empty strings.")
            blockers = []
        if reachability == "blocked" and not blockers:
            ERRORS.append(f"{prefix} blocked reachability requires blockers.")

        limitations = capability.get("limitations")
        if type(limitations) is not list or any(
            not _is_non_empty_string(item) for item in limitations
        ):
            ERRORS.append(f"{prefix} limitations must be a list of non-empty strings.")

        evidence = capability.get("verification_evidence")
        if type(evidence) is not list:
            ERRORS.append(f"{prefix} verification_evidence must be a list.")
            evidence = []
        for evidence_index, record in enumerate(evidence):
            evidence_prefix = f"{prefix} evidence at index {evidence_index}"
            expected_evidence_keys = {
                "evidence_id",
                "capability_id",
                "subject",
                "scope",
                "source_domain",
                "result",
                "commit",
                "run_id",
                "timestamp",
                "artifact_sha256",
                "provenance_status",
            }
            if not isinstance(record, dict):
                ERRORS.append(f"{evidence_prefix} must be an object.")
                continue
            if not _has_exact_keys(record, expected_evidence_keys):
                ERRORS.append(f"{evidence_prefix} has missing or unsupported fields.")
            evidence_id = record.get("evidence_id")
            if not _is_non_empty_string(evidence_id):
                ERRORS.append(f"{evidence_prefix} evidence_id must be a non-empty string.")
            elif evidence_id in evidence_ids:
                ERRORS.append(f"Duplicate or reused evidence_id: {evidence_id}")
            else:
                evidence_ids.add(evidence_id)
            if record.get("capability_id") != capability_id:
                ERRORS.append(f"{evidence_prefix} is not bound to its owning capability.")
            if not _is_non_empty_string(record.get("subject")):
                ERRORS.append(f"{evidence_prefix} subject must be a non-empty string.")
            scope = record.get("scope")
            allowed_scopes = (
                EVIDENCE_SCOPES_BY_CAPABILITY.get(capability_id, set())
                if type(capability_id) is str
                else set()
            )
            if not _is_enum(scope, allowed_scopes):
                ERRORS.append(f"{evidence_prefix} has an invalid scope.")
            expected_source = (
                EVIDENCE_SOURCE_BY_SCOPE.get(scope)
                if type(scope) is str
                else None
            )
            if record.get("source_domain") != expected_source:
                ERRORS.append(f"{evidence_prefix} source_domain does not match its scope.")
            if record.get("subject") != capability_id:
                ERRORS.append(f"{evidence_prefix} subject does not match its capability.")
            if record.get("provenance_status") != "declared_unverified":
                ERRORS.append(
                    f"{evidence_prefix} provenance must be labeled declared_unverified."
                )
            if not _is_enum(record.get("result"), {"passed", "failed"}):
                ERRORS.append(f"{evidence_prefix} has an invalid result.")
            commit = record.get("commit")
            if type(commit) is not str or re.fullmatch(r"[0-9a-fA-F]{7,40}", commit) is None:
                ERRORS.append(f"{evidence_prefix} commit must be a hexadecimal commit hash.")
            artifact_hash = record.get("artifact_sha256")
            if (
                type(artifact_hash) is not str
                or re.fullmatch(r"[0-9a-f]{64}", artifact_hash) is None
            ):
                ERRORS.append(
                    f"{evidence_prefix} artifact_sha256 must be a lowercase SHA-256 hex digest."
                )
            elif artifact_hash.lower() in evidence_artifact_hashes:
                ERRORS.append(
                    f"Evidence artifact is reused across records: {artifact_hash.lower()}"
                )
            else:
                evidence_artifact_hashes.add(artifact_hash.lower())
            if not is_non_negative_integer(record.get("run_id")) or record.get("run_id") == 0:
                ERRORS.append(f"{evidence_prefix} run_id must be a positive integer.")
            parse_iso_datetime(
                record.get("timestamp"),
                f"{evidence_prefix} timestamp",
            )
            if (
                capability_id == "devdoc" and scope != "devdoc_only"
            ) or (
                scope == "devdoc_only" and capability_id != "devdoc"
            ):
                ERRORS.append(
                    f"{evidence_prefix}: DevDoc evidence cannot establish IAM or live AWS verification."
                )
            if scope == "iam_authorization" and (
                capability_id != "policy_engine"
                or facts.get("authorization_boundary") != "trusted_iam_boundary"
            ):
                ERRORS.append(
                    f"{evidence_prefix}: IAM evidence requires a trusted policy authorization boundary."
                )
            if scope == "live_aws" and (
                capability_id not in {"s3_remediation", "verification_engine"}
                or facts.get("live_execution") != "enabled"
            ):
                ERRORS.append(
                    f"{evidence_prefix}: live AWS evidence requires enabled live execution on the owning capability."
                )

    legacy_components = data.get("components")
    if type(legacy_components) is list:
        legacy_ids = set()
        capability_by_id = {
            capability.get("id"): capability
            for capability in capabilities
            if isinstance(capability, dict)
            and type(capability.get("id")) is str
        }
        for component in legacy_components:
            if not isinstance(component, dict) or type(component.get("id")) is not str:
                continue
            legacy_id = component["id"]
            legacy_ids.add(legacy_id)
            capability = capability_by_id.get(legacy_id)
            if (
                capability is not None
                and _is_enum(component.get("status"), {
                    "implemented",
                    "implemented_local_review_workflow",
                    "implemented_and_locally_tested",
                })
                and capability.get("implementation_status") == "not_implemented"
            ):
                ERRORS.append(
                    f"Legacy component status for {legacy_id} conflicts with capability implementation_status."
                )
        if capability_ids != REQUIRED_CAPABILITY_IDS:
            ERRORS.append(
                "Schema 1.1 capability IDs do not match the fixed required capability IDs."
            )
        if legacy_ids != REQUIRED_CAPABILITY_IDS - {"approval_workflow"}:
            ERRORS.append(
                "Legacy component IDs do not match the fixed schema 1.1 component IDs."
            )

    gates = assessment.get("production_gates")
    expected_gate_keys = {
        "policy_authorization",
        "idempotency_state",
        "authenticated_human_approval",
        "audit_confirmed_grant_issuance",
        "durable_approval_state",
        "distributed_coordination",
        "live_s3_execution",
    }
    gate_values = {
        "policy_authorization": {"caller_allowlist_only", "trusted_boundary"},
        "idempotency_state": {"process_local", "durable"},
        "authenticated_human_approval": {"not_implemented", "implemented"},
        "audit_confirmed_grant_issuance": {"not_implemented", "implemented"},
        "durable_approval_state": {"not_implemented", "implemented"},
        "distributed_coordination": {"not_implemented", "implemented"},
        "live_s3_execution": {"disabled", "enabled"},
    }
    if not isinstance(gates, dict) or not _has_exact_keys(gates, expected_gate_keys):
        ERRORS.append("Schema 1.1 production_gates has missing or unsupported fields.")
        gates = {}
    else:
        for key, allowed in gate_values.items():
            if not _is_enum(gates.get(key), allowed):
                ERRORS.append(f"Schema 1.1 production gate {key} has an invalid value.")
        if gates.get("live_s3_execution") != "disabled":
            ERRORS.append("Schema 1.1 must represent LIVE S3 execution as disabled.")

    capabilities_by_id = {
        capability.get("id"): capability
        for capability in capabilities
        if isinstance(capability, dict) and type(capability.get("id")) is str
    }

    def facts_for(capability_id: str) -> dict:
        capability = capabilities_by_id.get(capability_id)
        if not isinstance(capability, dict):
            return {}
        facts = capability.get("facts")
        return facts if isinstance(facts, dict) else {}

    policy_facts = facts_for("policy_engine")
    idempotency_facts = facts_for("idempotency")
    approval_facts = facts_for("approval_workflow")
    remediation_facts = facts_for("s3_remediation")
    canonical_gates = {
        "policy_authorization": {
            "caller_supplied_bucket_allowlist": "caller_allowlist_only",
            "trusted_iam_boundary": "trusted_boundary",
        }.get(policy_facts.get("authorization_boundary")),
        "idempotency_state": idempotency_facts.get("state_persistence"),
        "authenticated_human_approval": approval_facts.get("authenticated_human_approval"),
        "audit_confirmed_grant_issuance": approval_facts.get("audit_confirmed_grant_issuance"),
        "durable_approval_state": approval_facts.get("durable_approval_state"),
        "distributed_coordination": approval_facts.get("distributed_coordination"),
        "live_s3_execution": remediation_facts.get("live_execution"),
    }
    if gates != canonical_gates:
        ERRORS.append(
            "Schema 1.1 production_gates contradict capability facts."
        )

    requirements = data.get("production_requirements")
    expected_blockers = []
    if type(requirements) is list:
        for requirement in requirements:
            if isinstance(requirement, dict):
                requirement_id = requirement.get("id")
                status = requirement.get("status")
                if status != "implemented" and _is_non_empty_string(requirement_id):
                    expected_blockers.append(f"requirement:{requirement_id}")
    gate_satisfaction = {
        "policy_authorization": "trusted_boundary",
        "idempotency_state": "durable",
        "authenticated_human_approval": "implemented",
        "audit_confirmed_grant_issuance": "implemented",
        "durable_approval_state": "implemented",
        "distributed_coordination": "implemented",
        "live_s3_execution": "enabled",
    }
    for gate, satisfied_value in gate_satisfaction.items():
        if canonical_gates.get(gate) != satisfied_value:
            expected_blockers.append(f"gate:{gate}")
    for capability in capabilities:
        if not isinstance(capability, dict):
            continue
        capability_id = capability.get("id")
        blockers = capability.get("blockers")
        if type(capability_id) is str and type(blockers) is list:
            expected_blockers.extend(
                f"capability:{capability_id}:{blocker}"
                for blocker in blockers
                if _is_non_empty_string(blocker)
            )

    readiness = assessment.get("production_readiness")
    if not isinstance(readiness, dict) or not _has_exact_keys(
        readiness, {"status", "blockers"}
    ):
        ERRORS.append("Schema 1.1 production_readiness has missing or unsupported fields.")
        return
    readiness_status = readiness.get("status")
    readiness_blockers = readiness.get("blockers")
    if not _is_enum(readiness_status, {"ready", "not_ready"}):
        ERRORS.append("Schema 1.1 production readiness has an invalid status.")
    if type(readiness_blockers) is not list or any(
        not _is_non_empty_string(item) for item in readiness_blockers
    ):
        ERRORS.append("Schema 1.1 production readiness blockers must be strings.")
        readiness_blockers = []
    if readiness_blockers != expected_blockers:
        ERRORS.append(
            "Schema 1.1 production readiness blockers do not match the derived blockers."
        )
    derived_status = "ready" if not expected_blockers else "not_ready"
    if readiness_status != derived_status:
        ERRORS.append(
            "Schema 1.1 production readiness status does not match its derived blockers."
        )

    if readiness_status == "ready" and expected_blockers:
        ERRORS.append(
            "Schema 1.1 production readiness cannot be ready while mandatory blockers remain."
        )


def _validate_schema_11_legacy_fields(data: dict) -> None:
    """Strictly validate the retained schema 1.0 compatibility fields."""

    project = data.get("project")
    if not isinstance(project, dict):
        ERRORS.append("Schema 1.1 project must be an object.")
    else:
        required_project_fields = {
            "name", "repository", "branch", "focus", "current_scope"
        }
        if not required_project_fields.issubset(project):
            ERRORS.append("Schema 1.1 project is missing required fields.")
        for field in ("name", "repository", "branch", "current_scope"):
            if not _is_non_empty_string(project.get(field)):
                ERRORS.append(f"Schema 1.1 project {field} must be a non-empty string.")
        focus = project.get("focus")
        if type(focus) is not list or any(
            not _is_non_empty_string(item) for item in focus
        ):
            ERRORS.append("Schema 1.1 project focus must be a list of non-empty strings.")

    development = data.get("development")
    if not isinstance(development, dict):
        ERRORS.append("Schema 1.1 development must be an object.")
    else:
        for field in ("stage", "current_milestone"):
            if not _is_non_empty_string(development.get(field)):
                ERRORS.append(f"Schema 1.1 development {field} must be a non-empty string.")
        if not _is_enum(
            development.get("deployment_status"), {"not_deployed", "deployed"}
        ):
            ERRORS.append("Schema 1.1 development deployment_status is invalid.")
        if type(development.get("default_dry_run")) is not bool:
            ERRORS.append("Schema 1.1 development default_dry_run must be a Boolean.")

    sections = {
        "components": {"id", "name", "status"},
        "security_controls": {"id", "status"},
        "production_requirements": {"id", "status"},
    }
    allowed_legacy_statuses = {
        "implemented",
        "implemented_local_review_workflow",
        "implemented_and_locally_tested",
        "pending",
    }
    for section, required_keys in sections.items():
        entries = data.get(section)
        if type(entries) is not list:
            ERRORS.append(f"Schema 1.1 {section} must be a list.")
            continue
        for index, entry in enumerate(entries):
            prefix = f"Schema 1.1 {section} entry {index}"
            if not isinstance(entry, dict) or set(entry) != required_keys:
                ERRORS.append(f"{prefix} has missing or unsupported fields.")
                continue
            for field in ("id", "status"):
                if not _is_non_empty_string(entry.get(field)):
                    ERRORS.append(f"{prefix} {field} must be a non-empty string.")
            if section == "components" and not _is_non_empty_string(entry.get("name")):
                ERRORS.append(f"{prefix} name must be a non-empty string.")
            if not _is_enum(entry.get("status"), allowed_legacy_statuses):
                ERRORS.append(f"{prefix} has an unmapped legacy status.")

        if section == "production_requirements":
            actual_ids = {
                entry.get("id") for entry in entries
                if isinstance(entry, dict) and type(entry.get("id")) is str
            }
            if actual_ids != REQUIRED_PRODUCTION_REQUIREMENT_IDS:
                ERRORS.append(
                    "Production requirement IDs do not match the fixed required IDs."
                )

    documentation = data.get("documentation")
    if not isinstance(documentation, dict):
        ERRORS.append("Schema 1.1 documentation must be an object.")
    else:
        for field in ("human_review_required", "generated_output"):
            values = documentation.get(field)
            if type(values) is not list or any(
                not _is_non_empty_string(value) for value in values
            ):
                ERRORS.append(
                    f"Schema 1.1 documentation {field} must be a list of non-empty strings."
                )
        latest = development.get("latest_verification") if isinstance(development, dict) else None
        if latest is not None and not isinstance(latest, dict):
            ERRORS.append("Schema 1.1 latest_verification must be an object when present.")


def validate_project_status() -> None:
    """Validate the project status registry."""

    check_file(STATUS_FILE, "Project status registry")

    if not STATUS_FILE.exists():
        return

    data = load_json_file(STATUS_FILE, "Project status")

    if data is None:
        return

    schema_version = data.get("schema_version")
    if type(schema_version) is not str or schema_version not in {"1.0", "1.1"}:
        ERRORS.append(
            "Project status schema_version must be the supported string '1.0' or '1.1'."
        )

    required_sections = [
        "schema_version",
        "project",
        "development",
        "components",
        "security_controls",
        "production_requirements",
        "documentation",
    ]

    for section in required_sections:
        if section not in data:
            ERRORS.append(
                f"Missing project status field: {section}"
            )

    if schema_version == "1.1":
        _validate_capability_assessment(data)
        _validate_schema_11_legacy_fields(data)

    development = data.get("development")

    if isinstance(development, dict):
        checkpoint = development.get("last_verified_checkpoint")

        if checkpoint is not None:
            parse_iso_date(
                checkpoint,
                "Project last_verified_checkpoint",
            )
        else:
            ERRORS.append(
                "Project last_verified_checkpoint is missing."
            )
    elif development is not None:
        ERRORS.append(
            "Project development section must be an object."
        )

    documentation = data.get("documentation", {})

    if isinstance(documentation, dict):
        review_files = documentation.get(
            "human_review_required", []
        )

        if isinstance(review_files, list):
            for relative_path in review_files:
                if isinstance(relative_path, str):
                    check_file(
                        PROJECT_ROOT / relative_path,
                        "Human-review document",
                    )
                else:
                    ERRORS.append(
                        "Invalid human-review document path."
                    )
        else:
            ERRORS.append(
                "Human-review documents must be a list."
            )

    elif documentation is not None:
        ERRORS.append(
            "Project documentation section must be an object."
        )

    components = data.get("components", [])

    if isinstance(components, list):
        component_ids = set()
        for component in components:
            if (
                not isinstance(component, dict)
                or not _is_non_empty_string(component.get("id"))
                or not _is_non_empty_string(component.get("status"))
            ):
                ERRORS.append(
                    "Invalid component entry in project registry."
                )
            elif component["id"] in component_ids:
                ERRORS.append(
                    f"Duplicate component id: {component['id']}"
                )
            else:
                component_ids.add(component["id"])
    else:
        ERRORS.append(
            "Project components must be a list."
        )

    security_controls = data.get("security_controls", [])

    if not isinstance(security_controls, list):
        ERRORS.append(
            "Project security_controls must be a list."
        )
    else:
        security_control_ids = set()
        for control in security_controls:
            if (
                not isinstance(control, dict)
                or not _is_non_empty_string(control.get("id"))
                or not _is_non_empty_string(control.get("status"))
            ):
                ERRORS.append(
                    "Invalid security control entry in project registry."
                )
            elif control["id"] in security_control_ids:
                ERRORS.append(
                    f"Duplicate security control id: {control['id']}"
                )
            else:
                security_control_ids.add(control["id"])

    production_requirements = data.get(
        "production_requirements", []
    )

    if not isinstance(production_requirements, list):
        ERRORS.append(
            "Project production_requirements must be a list."
        )
    else:
        requirement_ids = set()
        for requirement in production_requirements:
            if (
                not isinstance(requirement, dict)
                or not _is_non_empty_string(requirement.get("id"))
                or not _is_non_empty_string(requirement.get("status"))
            ):
                ERRORS.append(
                    "Invalid production requirement entry."
                )
            elif requirement["id"] in requirement_ids:
                ERRORS.append(
                    f"Duplicate production requirement id: {requirement['id']}"
                )
            else:
                requirement_ids.add(requirement["id"])


def validate_test_results() -> None:
    """Validate test execution evidence and reported test counts."""

    check_file(TEST_RESULTS_FILE, "Test results report")

    if not TEST_RESULTS_FILE.exists():
        return

    data = load_json_file(TEST_RESULTS_FILE, "Test results")

    if data is None:
        return

    required_fields = [
        "status",
        "started_at_utc",
        "completed_at_utc",
        "exit_code",
        "test_counts",
        "subtest_counts",
        "junit_counts",
    ]

    for field in required_fields:
        if field not in data:
            ERRORS.append(
                f"Missing test report field: {field}"
            )

    # Validate test execution status and exit code.

    status = data.get("status")
    exit_code = data.get("exit_code")

    if status not in ("passed", "failed"):
        ERRORS.append(
            "Test report status must be 'passed' or 'failed'."
        )

    if not isinstance(exit_code, int) or isinstance(exit_code, bool):
        ERRORS.append(
            "Test report exit_code must be an integer."
        )
    elif status == "passed" and exit_code != 0:
        ERRORS.append(
            "Passing test report must have exit code 0."
        )
    elif status == "failed" and exit_code == 0:
        ERRORS.append(
            "Failed test report must have a non-zero exit code."
        )

    # Validate test execution timestamps independently.

    started_at = parse_iso_datetime(
        data.get("started_at_utc"),
        "Test report started_at_utc",
    )

    completed_at = parse_iso_datetime(
        data.get("completed_at_utc"),
        "Test report completed_at_utc",
    )

    if (
        started_at is not None
        and completed_at is not None
        and completed_at < started_at
    ):
        ERRORS.append(
            "Test report completion timestamp precedes its start timestamp."
        )

    # Load test count sections.

    counts = data.get("test_counts", {})
    subtests = data.get("subtest_counts", {})
    junit = data.get("junit_counts", {})

    if not isinstance(counts, dict):
        ERRORS.append(
            "Main test counts must be an object."
        )
        return

    if not isinstance(subtests, dict):
        ERRORS.append(
            "Subtest counts must be an object."
        )
        return

    if not isinstance(junit, dict):
        ERRORS.append(
            "JUnit counts must be an object."
        )
        return

    # Required main test count fields.

    required_counts = [
        "passed",
        "failed",
        "errors",
        "skipped",
    ]

    for field in required_counts:
        if field not in counts:
            ERRORS.append(
                f"Missing main test count: {field}"
            )

    # Required subtest count fields.

    for field in ["passed", "failed"]:
        if field not in subtests:
            ERRORS.append(
                f"Missing subtest count: {field}"
            )

    if junit.get("total") is None:
        ERRORS.append(
            "JUnit total count is missing."
        )

    # Validate all reported counts as non-negative integers.

    count_sections = [
        (
            "main",
            counts,
            [
                "passed",
                "failed",
                "errors",
                "skipped",
                "xfailed",
                "xpassed",
            ],
        ),
        (
            "subtest",
            subtests,
            ["passed", "failed"],
        ),
        (
            "JUnit",
            junit,
            ["total", "failures", "errors", "skipped"],
        ),
    ]

    for category, source, fields in count_sections:
        for field in fields:
            # Optional main test counts default to zero.
            if category == "main" and field not in source:
                continue

            value = source.get(field)

            if not is_non_negative_integer(value):
                ERRORS.append(
                    f"Invalid {category} test count: {field}"
                )

    # A passing report cannot contain failures or errors.

    if status == "passed":
        if counts.get("failed", 0) > 0:
            ERRORS.append(
                "Passing report contains failed tests."
            )

        if counts.get("errors", 0) > 0:
            ERRORS.append(
                "Passing report contains test errors."
            )

        if junit.get("failures", 0) > 0:
            ERRORS.append(
                "Passing report contains JUnit failures."
            )

        if junit.get("errors", 0) > 0:
            ERRORS.append(
                "Passing report contains JUnit errors."
            )

    # Reconcile main tests and subtests against JUnit totals.

    main_fields = [
        "passed",
        "failed",
        "errors",
        "skipped",
        "xfailed",
        "xpassed",
    ]

    main_counts_valid = all(
        is_non_negative_integer(counts.get(field, 0))
        for field in main_fields
    )

    subtest_fields = ["passed", "failed"]

    subtest_counts_valid = all(
        is_non_negative_integer(subtests.get(field))
        for field in subtest_fields
    )

    junit_total = junit.get("total")

    if (
        main_counts_valid
        and subtest_counts_valid
        and is_non_negative_integer(junit_total)
    ):
        main_total = sum(
            counts.get(field, 0)
            for field in main_fields
        )

        subtest_total = sum(
            subtests.get(field, 0)
            for field in subtest_fields
        )

        reported_total = main_total + subtest_total

        if reported_total != junit_total:
            ERRORS.append(
                "Test count mismatch: main tests plus subtests "
                f"({reported_total}) do not match JUnit total "
                f"({junit_total})."
            )

    # IMPORTANT:
    # last_verified_checkpoint represents a project development
    # checkpoint. completed_at_utc represents an individual test run.
    #
    # They are independent timestamps and are NOT required to match.
    # Each value is validated separately above.
    #
    # CI may execute the same test suite on a later date without
    # changing the historical project checkpoint.


def validate_markdown_links() -> None:
    """Validate relative Markdown links throughout the repository."""

    pattern = re.compile(r"!?\[[^\]]*\]\(([^)]+)\)")

    markdown_files = list(PROJECT_ROOT.rglob("*.md"))

    excluded = {
        ".git",
        ".venv",
        ".pytest_cache",
        "__pycache__",
    }

    for source in markdown_files:
        relative = source.relative_to(PROJECT_ROOT)

        if any(
            part in excluded or part.startswith(".pytest-tmp")
            for part in relative.parts
        ):
            continue

        try:
            content = source.read_text(encoding="utf-8-sig")

        except (OSError, UnicodeDecodeError) as error:
            WARNINGS.append(
                f"Could not read Markdown file {relative}: {error}"
            )
            continue

        for match in pattern.finditer(content):
            raw_target = match.group(1).strip()

            # Ignore empty Markdown links.

            if not raw_target:
                continue

            target = raw_target.split()[0].strip("<>")

            if not target or target.startswith("#"):
                continue

            parsed = urlparse(target)

            # External URLs are outside local link validation.

            if parsed.scheme or parsed.netloc:
                continue

            target_path = unquote(parsed.path)

            if not target_path:
                continue

            resolved = (
                source.parent / target_path
            ).resolve()

            if not resolved.exists():
                ERRORS.append(
                    f"Broken local link in {relative}: {target}"
                )


def main() -> int:
    """Execute all documentation validation checks."""

    ERRORS.clear()
    WARNINGS.clear()

    print("===== DOCUMENTATION VALIDATION =====")

    # Required repository documents.

    for relative_path in REQUIRED_FILES:
        check_file(
            PROJECT_ROOT / relative_path,
            "Required document",
        )

    # Generated documentation inventory.

    check_file(
        INVENTORY_FILE,
        "Generated inventory",
    )

    # Structured metadata and evidence validation.

    print("\nValidating project status...")
    validate_project_status()

    print("Validating test results...")
    validate_test_results()

    # Markdown integrity.

    print("Validating Markdown links...")
    validate_markdown_links()

    # Final validation report.

    print("\n===== VALIDATION SUMMARY =====")
    print(f"Errors: {len(ERRORS)}")
    print(f"Warnings: {len(WARNINGS)}")

    for error in ERRORS:
        print(f"[ERROR] {error}")

    for warning in WARNINGS:
        print(f"[WARNING] {warning}")

    if ERRORS:
        print("\nDocumentation validation FAILED.")
        return 1

    print("\nDocumentation validation PASSED.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
