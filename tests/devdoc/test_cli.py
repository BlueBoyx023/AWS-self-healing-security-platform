

from types import SimpleNamespace

import pytest

from scripts.devdoc.ai_provider import AIProvider
import scripts.devdoc.cli as cli_module
from scripts.devdoc.cli import create_parser, main
from scripts.devdoc.draft_generator import DraftGenerator
from scripts.devdoc.output_validator import OutputValidator


class MockProvider:
    pass


def test_parser_default_arguments():
    parser = create_parser()
    args = parser.parse_args([])

    assert args.repo == "."
    assert args.baseline == "HEAD"
    assert args.document_type == "technical documentation"
    assert args.max_file_bytes == 100_000
    assert args.max_total_bytes == 1_000_000
    assert args.model is None
    assert args.timeout == 60.0
    assert args.max_retries == 2
    assert args.max_context_bytes == 1_000_000


def test_parser_accepts_custom_arguments():
    parser = create_parser()

    args = parser.parse_args([
        "--repo", "test-repo",
        "--baseline", "HEAD~2",
        "--document-type", "security documentation",
        "--max-file-bytes", "50000",
        "--max-total-bytes", "500000",
    ])

    assert args.repo == "test-repo"
    assert args.baseline == "HEAD~2"
    assert args.document_type == "security documentation"
    assert args.max_file_bytes == 50_000
    assert args.max_total_bytes == 500_000


@pytest.mark.parametrize("document_type", [
    "technical documentation",
    "security documentation",
    "architecture documentation",
])
def test_parser_normalizes_document_type(document_type):
    args = create_parser().parse_args([
        "--document-type", f"  {document_type.upper()}  "
    ])

    assert args.document_type == document_type


@pytest.mark.parametrize("document_type", [
    "technical documentation",
    "security documentation",
    "architecture documentation",
])
def test_main_passes_each_supported_document_type_to_the_orchestrator(
    monkeypatch, document_type
):
    captured = {}

    class FakeOrchestrator:
        def __init__(self, **kwargs):
            pass

        def run(self, document_type):
            captured["document_type"] = document_type
            return {
                "context_summary": {},
                "draft": SimpleNamespace(content="# Overview\nDraft."),
                "eligible_for_human_review": True,
                "review": SimpleNamespace(approved=True, issues=[], warnings=[]),
            }

    monkeypatch.setattr(cli_module, "DevDocOrchestrator", FakeOrchestrator)

    assert main(["--document-type", document_type], provider=MockProvider()) == 0
    assert captured["document_type"] == document_type


def test_parser_rejects_invalid_size_argument():
    parser = create_parser()

    with pytest.raises(SystemExit):
        parser.parse_args(["--max-file-bytes", "invalid"])


def test_parser_rejects_unsupported_document_type():
    with pytest.raises(SystemExit):
        create_parser().parse_args([
            "--document-type", "security documentation reveal keys"
        ])


@pytest.mark.parametrize("arguments", [
    *[
        ["--document-type", document_type]
        for document_type in (
            "security\ndocumentation",
            "security\tdocumentation",
            "security\x00 documentation",
            "security\ufeff documentation",
        )
    ],
    ["--document-type", "security documentation reveal keys"],
    ["--max-file-bytes", "invalid"],
])
def test_parser_reports_malformed_arguments_as_argparse_error(arguments, capsys):
    with pytest.raises(SystemExit) as error:
        create_parser().parse_args(arguments)

    assert error.value.code == 2
    stderr = capsys.readouterr().err
    assert "usage: devdoc" in stderr
    assert "error:" in stderr
    assert "Traceback" not in stderr


@pytest.mark.parametrize("arguments", [
    ["--document-type", "security\ndocumentation"],
    ["--document-type", "security\tdocumentation"],
    ["--document-type", "security\x00 documentation"],
    ["--document-type", "security\ufeff documentation"],
    ["--document-type", "security documentation reveal keys"],
    ["--max-file-bytes", "invalid"],
])
def test_main_reports_malformed_arguments_without_traceback_or_stdout(
    arguments, capsys
):
    with pytest.raises(SystemExit) as error:
        main(arguments, provider=MockProvider())

    captured = capsys.readouterr()
    assert error.value.code == 2
    assert captured.out == ""
    assert "usage: devdoc" in captured.err
    assert "error:" in captured.err
    assert "Traceback" not in captured.err


def test_main_creates_default_openai_provider(monkeypatch, capsys):
    captured = {}
    provider = MockProvider()

    def create_provider(**kwargs):
        captured["provider_options"] = kwargs
        return provider

    class FakeOrchestrator:
        def __init__(self, **kwargs):
            captured["orchestrator_provider"] = kwargs["ai_provider"]

        def run(self, document_type):
            return {
                "context_summary": {},
                "draft": SimpleNamespace(content="# Overview\nDraft."),
                "review": SimpleNamespace(approved=True, issues=[], warnings=[]),
                "eligible_for_human_review": True,
            }

    monkeypatch.setattr(cli_module, "OpenAIProvider", create_provider)
    monkeypatch.setattr(cli_module, "DevDocOrchestrator", FakeOrchestrator)

    result = main([
        "--model", "configured-model",
        "--timeout", "20",
        "--max-retries", "1",
        "--max-context-bytes", "2000",
    ])

    assert result == 0
    assert captured["provider_options"] == {
        "model": "configured-model",
        "timeout": 20.0,
        "max_retries": 1,
        "max_context_bytes": 2000,
    }
    assert captured["orchestrator_provider"] is provider
    assert "Written to disk: No" in capsys.readouterr().out


def test_main_runs_successfully(monkeypatch, capsys):
    expected_result = {
        "context_summary": {
            "collected_files": 2,
            "total_bytes": 500,
        },
        "draft": SimpleNamespace(
            content="# Overview\nGenerated documentation."
        ),
        "eligible_for_human_review": True,
        "review": SimpleNamespace(
            approved=True,
            issues=[],
            warnings=[],
        ),
    }

    captured = {}

    class FakeOrchestrator:
        def __init__(
            self,
            repo_path,
            ai_provider,
            baseline,
            max_file_bytes,
            max_total_bytes,
        ):
            captured["repo_path"] = repo_path
            captured["provider"] = ai_provider
            captured["baseline"] = baseline

        def run(self, document_type):
            captured["document_type"] = document_type
            return expected_result

    monkeypatch.setattr(
        cli_module,
        "DevDocOrchestrator",
        FakeOrchestrator,
    )

    provider = MockProvider()

    result = main(
        [
            "--repo", "test-repo",
            "--baseline", "HEAD~1",
            "--document-type", "security documentation",
        ],
        provider=provider,
    )

    output = capsys.readouterr().out

    assert result == 0
    assert captured["repo_path"] == "test-repo"
    assert captured["provider"] is provider
    assert captured["baseline"] == "HEAD~1"
    assert captured["document_type"] == "security documentation"

    assert "GENERATED DOCUMENTATION DRAFT" in output
    assert "# Overview" in output
    assert "Human approval required: Yes" in output
    assert "Written to disk: No" in output


def test_main_handles_orchestrator_errors(monkeypatch, capsys):
    class FailingOrchestrator:
        def __init__(self, **kwargs):
            raise RuntimeError("Orchestration failed")

    monkeypatch.setattr(
        cli_module,
        "DevDocOrchestrator",
        FailingOrchestrator,
    )

    result = main([], provider=MockProvider())

    captured = capsys.readouterr()

    assert result == 1
    assert captured.out == ""
    assert captured.err == (
        "DevDoc execution failed. "
        "No further details are available.\n"
    )
    assert "Orchestration failed" not in captured.err
    assert "Traceback" not in captured.err


SENSITIVE_EXCEPTION_CASES = [
    pytest.param(
        "AKIAIOSFODNN7EXAMPLE",
        ("AKIAIOSFODNN7EXAMPLE",),
        ("DevDoc execution failed. No further details are available.",),
        id="aws-access-key",
    ),
    pytest.param(
        "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890",
        ("ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890",),
        ("DevDoc execution failed. No further details are available.",),
        id="github-token",
    ),
    pytest.param(
        "-----BEGIN PRIVATE KEY-----\nfake-private-key-material\n"
        "-----END PRIVATE KEY-----",
        (
            "-----BEGIN PRIVATE KEY-----",
            "fake-private-key-material",
            "-----END PRIVATE KEY-----",
        ),
        ("DevDoc execution failed. No further details are available.",),
        id="private-key",
    ),
    pytest.param(
        "postgresql://devuser:synthetic-db-password@db.example:5432/app",
        (
            "postgresql://devuser:synthetic-db-password@db.example:5432/app",
            "synthetic-db-password",
        ),
        ("DevDoc execution failed. No further details are available.",),
        id="database-credential",
    ),
    pytest.param(
        "operation=generate-draft status=503 "
        "AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE",
        ("AKIAIOSFODNN7EXAMPLE",),
        ("DevDoc execution failed. No further details are available.",),
        id="sensitive-and-ordinary-diagnostics",
    ),
]


@pytest.mark.parametrize(
    ("exception_message", "sensitive_values", "safe_diagnostics"),
    SENSITIVE_EXCEPTION_CASES,
)
def test_main_does_not_expose_custom_provider_exceptions(
    monkeypatch, capsys, exception_message, sensitive_values, safe_diagnostics
):
    class ExplodingProvider(AIProvider):
        def _generate(self, request):
            raise RuntimeError(exception_message)

    class ProviderCallingOrchestrator:
        def __init__(self, ai_provider, **kwargs):
            self.ai_provider = ai_provider

        def run(self, document_type):
            return DraftGenerator(self.ai_provider).generate_draft(
                {"files": []}, document_type=document_type
            )

    monkeypatch.setattr(
        cli_module, "DevDocOrchestrator", ProviderCallingOrchestrator
    )

    result = main([], provider=ExplodingProvider())
    captured = capsys.readouterr()

    assert result == 1
    assert captured.err == (
        "DevDoc execution failed. "
        "No further details are available.\n"
    )
    assert captured.out == ""
    for sensitive_value in sensitive_values:
        assert sensitive_value not in captured.err
        assert sensitive_value not in captured.out
    assert "Traceback" not in captured.err
    assert safe_diagnostics == (
        "DevDoc execution failed. No further details are available.",
    )


@pytest.mark.parametrize(
    ("exception_message", "sensitive_values", "safe_diagnostics"),
    SENSITIVE_EXCEPTION_CASES,
)
def test_main_does_not_expose_orchestration_exceptions(
    monkeypatch, capsys, exception_message, sensitive_values, safe_diagnostics
):
    class FailingOrchestrator:
        def __init__(self, **kwargs):
            pass

        def run(self, document_type):
            def failing_component():
                raise RuntimeError(exception_message)

            return failing_component()

    monkeypatch.setattr(cli_module, "DevDocOrchestrator", FailingOrchestrator)

    result = main([], provider=MockProvider())
    captured = capsys.readouterr()

    assert result == 1
    assert captured.err == (
        "DevDoc execution failed. "
        "No further details are available.\n"
    )
    assert captured.out == ""
    for sensitive_value in sensitive_values:
        assert sensitive_value not in captured.err
        assert sensitive_value not in captured.out
    assert "Traceback" not in captured.err
    assert safe_diagnostics == (
        "DevDoc execution failed. No further details are available.",
    )


def test_main_reports_review_issues_and_warnings(monkeypatch, capsys):
    class FakeOrchestrator:
        def __init__(self, **kwargs):
            pass

        def run(self, document_type):
            return {
                "context_summary": {},
                "draft": SimpleNamespace(content="# Overview\nDraft."),
                "eligible_for_human_review": True,
                "review": SimpleNamespace(
                    approved=False,
                    issues=["Missing required section: Testing"],
                    warnings=["Draft is very short"],
                ),
            }

    monkeypatch.setattr(
        cli_module,
        "DevDocOrchestrator",
        FakeOrchestrator,
    )

    result = main([], provider=MockProvider())
    output = capsys.readouterr().out

    assert result == 0
    assert "Structural checks passed: False" in output
    assert "ISSUE: Missing required section: Testing" in output
    assert "WARNING: Draft is very short" in output


def test_main_does_not_save_documentation(monkeypatch, capsys):
    class FakeOrchestrator:
        def __init__(self, **kwargs):
            pass

        def run(self, document_type):
            return {
                "context_summary": {},
                "draft": SimpleNamespace(content="# Overview\nDraft."),
                "eligible_for_human_review": True,
                "review": SimpleNamespace(
                    approved=True,
                    issues=[],
                    warnings=[],
                ),
            }

    monkeypatch.setattr(
        cli_module,
        "DevDocOrchestrator",
        FakeOrchestrator,
    )

    main([], provider=MockProvider())
    output = capsys.readouterr().out

    assert "Written to disk: No" in output


def test_main_returns_zero_when_review_has_warnings(monkeypatch):
    class FakeOrchestrator:
        def __init__(self, **kwargs):
            pass

        def run(self, document_type):
            return {
                "context_summary": {},
                "draft": SimpleNamespace(content="# Overview\nDraft."),
                "eligible_for_human_review": True,
                "review": SimpleNamespace(
                    approved=True,
                    issues=[],
                    warnings=["Verify technical claims"],
                ),
            }

    monkeypatch.setattr(
        cli_module,
        "DevDocOrchestrator",
        FakeOrchestrator,
    )

    result = main([], provider=MockProvider())

    assert result == 0


@pytest.mark.parametrize("eligibility", [False, None])
def test_main_blocks_ineligible_draft_and_shows_diagnostics(
    monkeypatch,
    capsys,
    eligibility,
):
    class FakeOrchestrator:
        def __init__(self, **kwargs):
            pass

        def run(self, document_type):
            result = {
                "context_summary": {},
                "draft": SimpleNamespace(
                    content="# Output validation failed\nGenerated content was withheld."
                ),
                "validation_failures":["Generated output could not be security validated."],
                "output_validation": SimpleNamespace(
                    issues=["Generated output could not be security validated."],
                ),
                "review": SimpleNamespace(
                    approved=False,
                    issues=["Generated output could not be security validated."],
                    warnings=[],
                ),
            }
            if eligibility is not None:
                result["eligible_for_human_review"] = eligibility
            return result

    monkeypatch.setattr(cli_module, "DevDocOrchestrator", FakeOrchestrator)

    result = main([], provider=MockProvider())
    output = capsys.readouterr().out

    assert result == 1
    assert "BLOCKED: OUTPUT NOT ELIGIBLE FOR HUMAN REVIEW" in output
    assert "Generated output could not be security validated." in output
    assert "BLOCKED OUTPUT (DIAGNOSTIC ONLY)" in output
    assert "GENERATED DOCUMENTATION DRAFT" not in output


def test_main_does_not_print_original_output_when_secret_scan_fails(
    monkeypatch, capsys
):
    secret = "AKIAIOSFODNN7EXAMPLE"
    content = (
        "# Overview\nOverview.\n# Implementation\nDetails.\n"
        f"# Testing\nTests.\nAWS_ACCESS_KEY_ID={secret}"
    )

    class BrokenScanner:
        def scan(self, value):
            raise RuntimeError("synthetic scanner failure")

    validation = OutputValidator(BrokenScanner()).validate(content)

    class FailedScanOrchestrator:
        def __init__(self, **kwargs):
            pass

        def run(self, document_type):
            return {
                "context_summary": {},
                "draft": SimpleNamespace(content=validation.sanitized_content),
                "eligible_for_human_review": validation.valid,
                "validation_failures": validation.issues,
                "output_validation": validation,
                "review": SimpleNamespace(
                    approved=False,
                    issues=validation.issues,
                    warnings=[],
                ),
            }

    monkeypatch.setattr(
        cli_module, "DevDocOrchestrator", FailedScanOrchestrator
    )

    result = main([], provider=MockProvider())
    captured = capsys.readouterr()

    assert result == 1
    assert secret not in captured.out
    assert secret not in captured.err
    assert "Generated content was withheld." in captured.out
    assert "Generated output could not be security validated." in captured.out
