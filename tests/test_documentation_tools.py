
import json
from copy import deepcopy

import pytest

from scripts import generate_docs, validate_docs


@pytest.fixture(autouse=True)
def reset_validation_state():
    validate_docs.ERRORS.clear()
    validate_docs.WARNINGS.clear()

    yield

    validate_docs.ERRORS.clear()
    validate_docs.WARNINGS.clear()


def test_validator_module_imports():
    assert callable(validate_docs.main)


def test_project_status_rejects_invalid_json(tmp_path, monkeypatch):
    status_file = tmp_path / "project_status.json"
    status_file.write_text("{ invalid json", encoding="utf-8")

    monkeypatch.setattr(validate_docs, "STATUS_FILE", status_file)

    validate_docs.validate_project_status()

    assert any(
        "JSON error" in error
        for error in validate_docs.ERRORS
    )


def test_project_status_rejects_invalid_component(tmp_path, monkeypatch):
    status_file = tmp_path / "project_status.json"

    status_file.write_text(
        json.dumps({
            "schema_version": "1.0",
            "project": {},
            "development": {},
            "components": [{"id": "", "status": ""}],
            "security_controls": [],
            "production_requirements": [],
            "documentation": {
                "human_review_required": []
            },
        }),
        encoding="utf-8",
    )

    monkeypatch.setattr(validate_docs, "STATUS_FILE", status_file)

    validate_docs.validate_project_status()

    assert any(
        "Invalid component" in error
        for error in validate_docs.ERRORS
    )


def _schema_11_status():
    return json.loads(
        validate_docs.STATUS_FILE.read_text(encoding="utf-8-sig")
    )


def _validate_status_data(tmp_path, monkeypatch, data):
    data["documentation"]["human_review_required"] = []
    status_file = tmp_path / "project_status.json"
    status_file.write_text(json.dumps(data), encoding="utf-8")
    monkeypatch.setattr(validate_docs, "STATUS_FILE", status_file)
    monkeypatch.setattr(validate_docs, "PROJECT_ROOT", tmp_path)
    validate_docs.ERRORS.clear()
    validate_docs.validate_project_status()
    return list(validate_docs.ERRORS)


def _evidence(
    capability_id,
    *,
    scope,
    source_domain,
    evidence_id="evidence-1",
    artifact_sha256="a" * 64,
):
    return {
        "evidence_id": evidence_id,
        "capability_id": capability_id,
        "subject": capability_id,
        "scope": scope,
        "source_domain": source_domain,
        "result": "passed",
        "commit": "0123456789abcdef0123456789abcdef01234567",
        "run_id": 12345,
        "timestamp": "2026-12-08T12:00:00Z",
        "artifact_sha256": artifact_sha256,
        "provenance_status": "declared_unverified",
    }


def test_project_status_accepts_valid_schema_1_0(tmp_path, monkeypatch):
    data = _schema_11_status()
    data["schema_version"] = "1.0"
    data.pop("capability_assessment")

    assert _validate_status_data(tmp_path, monkeypatch, data) == []


def test_project_status_accepts_valid_schema_1_1(tmp_path, monkeypatch):
    assert _validate_status_data(
        tmp_path, monkeypatch, _schema_11_status()
    ) == []


@pytest.mark.parametrize("version", [None, "2.0", 1.1, True])
def test_project_status_rejects_missing_or_unsupported_schema_version(
    tmp_path, monkeypatch, version
):
    data = _schema_11_status()
    if version is None:
        data.pop("schema_version")
    else:
        data["schema_version"] = version

    errors = _validate_status_data(tmp_path, monkeypatch, data)

    assert any("schema_version" in error for error in errors)


def test_project_status_rejects_missing_schema_1_1_fields(
    tmp_path, monkeypatch
):
    data = _schema_11_status()
    data["capability_assessment"].pop("production_gates")

    errors = _validate_status_data(tmp_path, monkeypatch, data)

    assert any("missing or unsupported fields" in error for error in errors)


@pytest.mark.parametrize("invalid_value", [[], "unknown-status"])
def test_project_status_rejects_invalid_capability_types_and_enums(
    tmp_path, monkeypatch, invalid_value
):
    data = _schema_11_status()
    data["capability_assessment"]["capabilities"][0][
        "implementation_status"
    ] = invalid_value

    errors = _validate_status_data(tmp_path, monkeypatch, data)

    assert any("implementation_status" in error for error in errors)


def test_project_status_rejects_duplicate_json_keys(tmp_path, monkeypatch):
    status_file = tmp_path / "project_status.json"
    status_file.write_text(
        '{"schema_version":"1.0","schema_version":"1.1"}',
        encoding="utf-8",
    )
    monkeypatch.setattr(validate_docs, "STATUS_FILE", status_file)
    validate_docs.ERRORS.clear()

    validate_docs.validate_project_status()

    assert any("Duplicate JSON key" in error for error in validate_docs.ERRORS)


def test_project_status_rejects_duplicate_capability_ids(
    tmp_path, monkeypatch
):
    data = _schema_11_status()
    duplicate = deepcopy(data["capability_assessment"]["capabilities"][0])
    data["capability_assessment"]["capabilities"].append(duplicate)

    errors = _validate_status_data(tmp_path, monkeypatch, data)

    assert any("Duplicate schema 1.1 capability id" in error for error in errors)


@pytest.mark.parametrize("unexpected", [False, True])
def test_project_status_requires_fixed_capability_ids(
    tmp_path, monkeypatch, unexpected
):
    data = _schema_11_status()
    capabilities = data["capability_assessment"]["capabilities"]
    if unexpected:
        added = deepcopy(capabilities[0])
        added["id"] = "unexpected_capability"
        capabilities.append(added)
    else:
        capabilities[:] = [
            item for item in capabilities if item["id"] != "approval_workflow"
        ]

    errors = _validate_status_data(tmp_path, monkeypatch, data)

    assert any("fixed required capability IDs" in error for error in errors)


@pytest.mark.parametrize("unexpected", [False, True])
def test_project_status_requires_fixed_production_requirement_ids(
    tmp_path, monkeypatch, unexpected
):
    data = _schema_11_status()
    requirements = data["production_requirements"]
    if unexpected:
        requirements.append({"id": "unexpected_requirement", "status": "pending"})
    else:
        requirements[:] = [
            item for item in requirements if item["id"] != "human_approval_workflow"
        ]

    errors = _validate_status_data(tmp_path, monkeypatch, data)

    assert any("fixed required IDs" in error for error in errors)


def test_project_status_rejects_legacy_alias_mismatch(tmp_path, monkeypatch):
    data = _schema_11_status()
    data["capability_assessment"]["capabilities"][0][
        "implementation_status"
    ] = "not_implemented"

    errors = _validate_status_data(tmp_path, monkeypatch, data)

    assert any("conflicts with capability implementation_status" in error for error in errors)


def test_project_status_rejects_integrated_unimplemented_capability(
    tmp_path, monkeypatch
):
    data = _schema_11_status()
    capability = data["capability_assessment"]["capabilities"][0]
    capability["implementation_status"] = "not_implemented"
    capability["workflow_integration_status"] = "integrated"

    errors = _validate_status_data(tmp_path, monkeypatch, data)

    assert any(
        "invalid implementation/integration/reachability combination" in error
        for error in errors
    )


@pytest.mark.parametrize(
    "state",
    [
        ("not_implemented", "partial", "reachable"),
        ("not_implemented", "integrated", "reachable"),
        ("implemented", "blocked", "reachable"),
        ("implemented", "not_integrated", "reachable"),
    ],
)
def test_project_status_rejects_contradictory_integration_states(
    tmp_path, monkeypatch, state
):
    data = _schema_11_status()
    capability = data["capability_assessment"]["capabilities"][0]
    (
        capability["implementation_status"],
        capability["workflow_integration_status"],
        capability["reachability"],
    ) = state
    if state[2] == "blocked":
        capability["blockers"] = ["test_blocker"]

    errors = _validate_status_data(tmp_path, monkeypatch, data)

    assert any("invalid implementation/integration/reachability combination" in error for error in errors)


def test_project_status_rejects_blocked_reachability_without_blockers(
    tmp_path, monkeypatch
):
    data = _schema_11_status()
    capability = data["capability_assessment"]["capabilities"][0]
    capability["reachability"] = "blocked"
    capability["blockers"] = []

    errors = _validate_status_data(tmp_path, monkeypatch, data)

    assert any("blocked reachability requires blockers" in error for error in errors)


def test_project_status_rejects_ready_with_unresolved_blockers(
    tmp_path, monkeypatch
):
    data = _schema_11_status()
    data["capability_assessment"]["production_readiness"]["status"] = "ready"

    errors = _validate_status_data(tmp_path, monkeypatch, data)

    assert any("does not match its derived blockers" in error for error in errors)


def test_project_status_rejects_devdoc_evidence_for_iam(tmp_path, monkeypatch):
    data = _schema_11_status()
    evidence = _evidence(
        "devdoc", scope="iam_authorization", source_domain="iam"
    )
    devdoc = next(
        capability for capability in data["capability_assessment"]["capabilities"]
        if capability["id"] == "devdoc"
    )
    devdoc["verification_evidence"].append(evidence)

    errors = _validate_status_data(tmp_path, monkeypatch, data)

    assert any("DevDoc evidence cannot establish IAM" in error for error in errors)


def test_project_status_rejects_evidence_subject_mismatch(
    tmp_path, monkeypatch
):
    data = _schema_11_status()
    evidence = _evidence(
        "devdoc", scope="devdoc_only", source_domain="devdoc"
    )
    evidence["subject"] = "policy_engine"
    devdoc = next(
        capability for capability in data["capability_assessment"]["capabilities"]
        if capability["id"] == "devdoc"
    )
    devdoc["verification_evidence"].append(evidence)

    errors = _validate_status_data(tmp_path, monkeypatch, data)

    assert any("subject does not match its capability" in error for error in errors)


def test_project_status_rejects_evidence_reuse_across_capabilities(
    tmp_path, monkeypatch
):
    data = _schema_11_status()
    capabilities = data["capability_assessment"]["capabilities"]
    devdoc = next(item for item in capabilities if item["id"] == "devdoc")
    policy = next(item for item in capabilities if item["id"] == "policy_engine")
    devdoc_evidence = _evidence(
        "devdoc", scope="devdoc_only", source_domain="devdoc"
    )
    policy_evidence = _evidence(
        "policy_engine",
        scope="module_tests",
        source_domain="unit_test",
        evidence_id="evidence-2",
    )
    policy_evidence["artifact_sha256"] = devdoc_evidence["artifact_sha256"]
    devdoc["verification_evidence"].append(devdoc_evidence)
    policy["verification_evidence"].append(policy_evidence)

    errors = _validate_status_data(tmp_path, monkeypatch, data)

    assert any("Evidence artifact is reused" in error for error in errors)


def test_project_status_accepts_lowercase_sha256_and_valid_evidence_records(
    tmp_path, monkeypatch
):
    data = _schema_11_status()
    capabilities = data["capability_assessment"]["capabilities"]
    devdoc = next(item for item in capabilities if item["id"] == "devdoc")
    policy = next(item for item in capabilities if item["id"] == "policy_engine")
    devdoc["verification_evidence"].append(
        _evidence(
            "devdoc",
            scope="devdoc_only",
            source_domain="devdoc",
            artifact_sha256="a" * 64,
        )
    )
    policy["verification_evidence"].append(
        _evidence(
            "policy_engine",
            scope="module_tests",
            source_domain="unit_test",
            evidence_id="evidence-policy",
            artifact_sha256="b" * 64,
        )
    )

    assert _validate_status_data(tmp_path, monkeypatch, data) == []


def test_project_status_rejects_uppercase_sha256(tmp_path, monkeypatch):
    data = _schema_11_status()
    devdoc = next(
        item for item in data["capability_assessment"]["capabilities"]
        if item["id"] == "devdoc"
    )
    devdoc["verification_evidence"].append(
        _evidence(
            "devdoc",
            scope="devdoc_only",
            source_domain="devdoc",
            artifact_sha256="AB" * 32,
        )
    )

    errors = _validate_status_data(tmp_path, monkeypatch, data)

    assert any("lowercase SHA-256" in error for error in errors)


def test_project_status_rejects_same_sha256_with_different_casing(
    tmp_path, monkeypatch
):
    data = _schema_11_status()
    capabilities = data["capability_assessment"]["capabilities"]
    devdoc = next(item for item in capabilities if item["id"] == "devdoc")
    policy = next(item for item in capabilities if item["id"] == "policy_engine")
    digest = "a3" * 32
    devdoc["verification_evidence"].append(
        _evidence(
            "devdoc",
            scope="devdoc_only",
            source_domain="devdoc",
            artifact_sha256=digest,
        )
    )
    policy["verification_evidence"].append(
        _evidence(
            "policy_engine",
            scope="module_tests",
            source_domain="unit_test",
            evidence_id="evidence-policy",
            artifact_sha256=digest.upper(),
        )
    )

    errors = _validate_status_data(tmp_path, monkeypatch, data)

    assert any("lowercase SHA-256" in error for error in errors)


def test_project_status_rejects_duplicate_canonical_artifact_hashes(
    tmp_path, monkeypatch
):
    data = _schema_11_status()
    capabilities = data["capability_assessment"]["capabilities"]
    devdoc = next(item for item in capabilities if item["id"] == "devdoc")
    policy = next(item for item in capabilities if item["id"] == "policy_engine")
    digest = "c4" * 32
    devdoc["verification_evidence"].append(
        _evidence(
            "devdoc",
            scope="devdoc_only",
            source_domain="devdoc",
            artifact_sha256=digest,
        )
    )
    policy["verification_evidence"].append(
        _evidence(
            "policy_engine",
            scope="module_tests",
            source_domain="unit_test",
            evidence_id="evidence-policy",
            artifact_sha256=digest,
        )
    )

    errors = _validate_status_data(tmp_path, monkeypatch, data)

    assert any("Evidence artifact is reused" in error for error in errors)


def test_project_status_rejects_relabeled_devdoc_evidence(
    tmp_path, monkeypatch
):
    data = _schema_11_status()
    evidence = _evidence(
        "policy_engine", scope="iam_authorization", source_domain="devdoc"
    )
    policy = next(
        item for item in data["capability_assessment"]["capabilities"]
        if item["id"] == "policy_engine"
    )
    policy["verification_evidence"].append(evidence)

    errors = _validate_status_data(tmp_path, monkeypatch, data)

    assert any("source_domain does not match its scope" in error for error in errors)


@pytest.mark.parametrize(
    ("gate", "invalid_value"),
    [("idempotency_state", "durable"), ("policy_authorization", "trusted_boundary")],
)
def test_project_status_rejects_gates_contradicting_capability_facts(
    tmp_path, monkeypatch, gate, invalid_value
):
    data = _schema_11_status()
    data["capability_assessment"]["production_gates"][gate] = invalid_value

    errors = _validate_status_data(tmp_path, monkeypatch, data)

    assert any("production_gates contradict capability facts" in error for error in errors)


def test_unimplemented_approval_controls_remain_readiness_blockers(
    tmp_path, monkeypatch
):
    data = _schema_11_status()
    errors = _validate_status_data(tmp_path, monkeypatch, data)

    assert errors == []
    blockers = data["capability_assessment"]["production_readiness"]["blockers"]
    for gate in (
        "authenticated_human_approval",
        "audit_confirmed_grant_issuance",
        "durable_approval_state",
        "distributed_coordination",
    ):
        assert f"gate:{gate}" in blockers


@pytest.mark.parametrize(
    ("field", "invalid_value", "message"),
    [
        ("subject", "", "subject"),
        ("scope", "unknown", "scope"),
        ("commit", "not-a-commit", "commit"),
        ("run_id", True, "run_id"),
        ("timestamp", "2026-12-08T12:00:00", "timestamp"),
    ],
)
def test_project_status_validates_evidence_fields(
    tmp_path, monkeypatch, field, invalid_value, message
):
    data = _schema_11_status()
    evidence = {
        "evidence_id": "evidence-invalid-field",
        "capability_id": "devdoc",
        "subject": "devdoc_context_builder",
        "scope": "devdoc_only",
        "source_domain": "devdoc",
        "result": "passed",
        "commit": "0123456789abcdef0123456789abcdef01234567",
        "run_id": 12345,
        "timestamp": "2026-12-08T12:00:00Z",
        "artifact_sha256": "1" * 64,
        "provenance_status": "declared_unverified",
    }
    devdoc = next(
        capability
        for capability in data["capability_assessment"]["capabilities"]
        if capability["id"] == "devdoc"
    )
    evidence[field] = invalid_value
    devdoc["verification_evidence"].append(evidence)

    errors = _validate_status_data(tmp_path, monkeypatch, data)

    assert any(message in error for error in errors)


def test_project_status_rejects_live_s3_as_enabled(tmp_path, monkeypatch):
    data = _schema_11_status()
    data["capability_assessment"]["production_gates"][
        "live_s3_execution"
    ] = "enabled"

    errors = _validate_status_data(tmp_path, monkeypatch, data)

    assert any("must represent LIVE S3 execution as disabled" in error for error in errors)


def test_inventory_remains_compatible_with_schema_1_1_status(
    tmp_path, monkeypatch
):
    docs_dir = tmp_path / "docs"
    generated_dir = docs_dir / "generated"
    generated_dir.mkdir(parents=True)
    reviewed_doc = docs_dir / "security-design.md"
    reviewed_doc.write_text("# Security design\n", encoding="utf-8")
    status_file = tmp_path / "documentation" / "project_status.json"
    status_file.parent.mkdir()
    data = _schema_11_status()
    data["documentation"]["human_review_required"] = [
        "docs/security-design.md"
    ]
    status_file.write_text(json.dumps(data), encoding="utf-8")
    output_file = generated_dir / "documentation_inventory.md"

    monkeypatch.setattr(generate_docs, "PROJECT_ROOT", tmp_path)
    monkeypatch.setattr(generate_docs, "STATUS_FILE", status_file)
    monkeypatch.setattr(generate_docs, "OUTPUT_FILE", output_file)

    generate_docs.generate_inventory()

    inventory = output_file.read_text(encoding="utf-8")
    assert "Human review required" in inventory
    assert "docs/security-design.md" in inventory


@pytest.mark.parametrize("schema_version", ["1.0", "1.1"])
def test_generator_supports_schema_1_0_and_1_1(
    tmp_path, monkeypatch, schema_version
):
    docs_dir = tmp_path / "docs"
    generated_dir = docs_dir / "generated"
    generated_dir.mkdir(parents=True)
    (docs_dir / "guide.md").write_text("# Guide\n", encoding="utf-8")
    status_file = tmp_path / "project_status.json"
    status_file.write_text(
        json.dumps({
            "schema_version": schema_version,
            "documentation": {"human_review_required": []},
        }),
        encoding="utf-8",
    )
    output_file = generated_dir / "inventory.md"
    monkeypatch.setattr(generate_docs, "PROJECT_ROOT", tmp_path)
    monkeypatch.setattr(generate_docs, "STATUS_FILE", status_file)
    monkeypatch.setattr(generate_docs, "OUTPUT_FILE", output_file)

    generate_docs.generate_inventory()

    assert output_file.is_file()
    assert "guide.md" in output_file.read_text(encoding="utf-8")


@pytest.mark.parametrize(
    "duplicate_json",
    [
        '{"documentation": {"human_review_required": []}, "documentation": {"human_review_required": []}}',
        '{"documentation": {"human_review_required": [], "human_review_required": []}}',
    ],
)
def test_generator_rejects_duplicate_json_keys(
    tmp_path, monkeypatch, duplicate_json
):
    status_file = tmp_path / "project_status.json"
    status_file.write_text(duplicate_json, encoding="utf-8")
    monkeypatch.setattr(generate_docs, "STATUS_FILE", status_file)

    with pytest.raises(generate_docs.DuplicateJSONKeyError):
        generate_docs.load_project_status()


def test_test_results_rejects_invalid_json(tmp_path, monkeypatch):
    results_file = tmp_path / "test_results.json"
    results_file.write_text("{ invalid json", encoding="utf-8")

    monkeypatch.setattr(
        validate_docs,
        "TEST_RESULTS_FILE",
        results_file,
    )

    validate_docs.validate_test_results()

    assert any(
        "JSON error" in error
        for error in validate_docs.ERRORS
    )


def test_test_results_rejects_passing_report_with_failures(
    tmp_path, monkeypatch
):
    results_file = tmp_path / "test_results.json"

    results_file.write_text(
        json.dumps({
            "status": "passed",
            "started_at_utc": "2026-11-19T09:00:00+00:00",
            "completed_at_utc": "2026-11-19T09:01:00+00:00",
            "exit_code": 0,
            "test_counts": {
                "passed": 90,
                "failed": 1,
                "errors": 0,
                "skipped": 0,
            },
            "subtest_counts": {
                "passed": 9,
                "failed": 0,
            },
            "junit_counts": {
                "total": 100,
                "failures": 1,
                "errors": 0,
                "skipped": 0,
            },
        }),
        encoding="utf-8",
    )

    monkeypatch.setattr(
        validate_docs,
        "TEST_RESULTS_FILE",
        results_file,
    )

    validate_docs.validate_test_results()

    assert any(
        "failed tests" in error
        for error in validate_docs.ERRORS
    )


def test_test_results_rejects_inconsistent_counts(
    tmp_path, monkeypatch
):
    results_file = tmp_path / "test_results.json"

    results_file.write_text(
        json.dumps({
            "status": "passed",
            "started_at_utc": "2026-11-19T09:00:00+00:00",
            "completed_at_utc": "2026-11-19T09:01:00+00:00",
            "exit_code": 0,
            "test_counts": {
                "passed": 90,
                "failed": 0,
                "errors": 0,
                "skipped": 0,
            },
            "subtest_counts": {
                "passed": 9,
                "failed": 0,
            },
            "junit_counts": {
                "total": 100,
                "failures": 0,
                "errors": 0,
                "skipped": 0,
            },
        }),
        encoding="utf-8",
    )

    monkeypatch.setattr(
        validate_docs,
        "TEST_RESULTS_FILE",
        results_file,
    )

    validate_docs.validate_test_results()

    assert any(
        "count" in error.lower()
        for error in validate_docs.ERRORS
    )


def test_passing_report_accepts_different_project_checkpoint_date(
    tmp_path, monkeypatch
):
    status_file = tmp_path / "project_status.json"

    status_file.write_text(
        json.dumps({
            "development": {
                "last_verified_checkpoint": "2026-11-19"
            }
        }),
        encoding="utf-8",
    )

    results_file = tmp_path / "test_results.json"

    results_file.write_text(
        json.dumps({
            "status": "passed",
            "started_at_utc": "2026-11-22T09:00:00+00:00",
            "completed_at_utc": "2026-11-22T09:01:00+00:00",
            "exit_code": 0,
            "test_counts": {
                "passed": 1,
                "failed": 0,
                "errors": 0,
                "skipped": 0,
            },
            "subtest_counts": {
                "passed": 0,
                "failed": 0,
            },
            "junit_counts": {
                "total": 1,
                "failures": 0,
                "errors": 0,
                "skipped": 0,
            },
        }),
        encoding="utf-8",
    )

    monkeypatch.setattr(
        validate_docs,
        "STATUS_FILE",
        status_file,
    )

    monkeypatch.setattr(
        validate_docs,
        "TEST_RESULTS_FILE",
        results_file,
    )

    validate_docs.validate_test_results()

    assert validate_docs.ERRORS == []


def test_inventory_does_not_overwrite_manual_security_documents(
    tmp_path, monkeypatch
):
    docs_dir = tmp_path / "docs"
    generated_dir = docs_dir / "generated"
    generated_dir.mkdir(parents=True)

    security_doc = docs_dir / "security-design.md"
    original_content = (
        "# Human maintained security design\n\nReview required.\n"
    )
    security_doc.write_text(original_content, encoding="utf-8")

    (tmp_path / "documentation").mkdir()

    status_file = tmp_path / "documentation" / "project_status.json"

    status_file.write_text(
        json.dumps({
            "documentation": {
                "human_review_required": ["docs/security-design.md"]
            }
        }),
        encoding="utf-8",
    )

    (tmp_path / ".pytest-tmp-fixture").mkdir()

    (tmp_path / ".pytest-tmp-fixture" / "README.md").write_text(
        "# Test fixture, not a project document\n",
        encoding="utf-8",
    )

    output_file = generated_dir / "documentation_inventory.md"

    monkeypatch.setattr(generate_docs, "PROJECT_ROOT", tmp_path)
    monkeypatch.setattr(generate_docs, "STATUS_FILE", status_file)
    monkeypatch.setattr(generate_docs, "OUTPUT_FILE", output_file)

    generate_docs.generate_inventory()

    assert security_doc.read_text(encoding="utf-8") == original_content

    inventory = output_file.read_text(encoding="utf-8")

    assert "docs/security-design.md" in inventory
    assert ".pytest-tmp-fixture" not in inventory


def test_markdown_validator_handles_empty_link(tmp_path, monkeypatch):
    markdown_file = tmp_path / "README.md"

    markdown_file.write_text(
        "An empty link: []()",
        encoding="utf-8",
    )

    monkeypatch.setattr(
        validate_docs,
        "PROJECT_ROOT",
        tmp_path,
    )

    validate_docs.validate_markdown_links()

    assert isinstance(validate_docs.ERRORS, list)


def test_markdown_validator_detects_broken_local_link(
    tmp_path, monkeypatch
):
    markdown_file = tmp_path / "README.md"

    markdown_file.write_text(
        "[Missing document](missing.md)",
        encoding="utf-8",
    )

    monkeypatch.setattr(
        validate_docs,
        "PROJECT_ROOT",
        tmp_path,
    )

    validate_docs.validate_markdown_links()

    assert any(
        "Broken local link" in error
        for error in validate_docs.ERRORS
    )


def test_markdown_validator_ignores_pytest_temporary_directories(
    tmp_path, monkeypatch
):
    temporary_dir = tmp_path / ".pytest-tmp-fixture"
    temporary_dir.mkdir()

    (temporary_dir / "README.md").write_text(
        "[Fixture link](missing.md)",
        encoding="utf-8",
    )

    monkeypatch.setattr(
        validate_docs,
        "PROJECT_ROOT",
        tmp_path,
    )

    validate_docs.validate_markdown_links()

    assert validate_docs.ERRORS == []
