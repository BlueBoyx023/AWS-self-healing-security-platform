

from pathlib import Path

import pytest

import scripts.devdoc.orchestrator as orchestrator_module
from scripts.devdoc.ai_provider import AIProvider, AIResponse
from scripts.devdoc.documentation_reviewer import ReviewResult
from scripts.devdoc.orchestrator import DevDocOrchestrator
from scripts.devdoc.output_validator import OutputValidator
from scripts.devdoc.secret_scanner import SecretScanResult


class MockProvider(AIProvider):
    def __init__(self):
        super().__init__()

    def _generate(self, request):
        return AIResponse(
            content=(
                "# Overview\n"
                "Project overview details.\n\n"
                "# Implementation\n"
                "Implementation details.\n\n"
                "# Testing\n"
                "Testing details."
            ),
            provider="mock",
            model="test-model",
        )


def test_orchestrator_initializes():
    orchestrator = DevDocOrchestrator(
        repo_path=".",
        ai_provider=MockProvider(),
    )

    assert orchestrator.git_analyzer is not None
    assert orchestrator.change_classifier is not None
    assert orchestrator.context_builder is not None
    assert orchestrator.draft_generator is not None
    assert orchestrator.documentation_reviewer is not None


def test_orchestrator_construction_and_invalid_input_do_not_inspect_repository(
    monkeypatch,
):
    filesystem_calls = []
    for operation_name in ("resolve", "exists", "is_dir"):
        original = getattr(Path, operation_name)

        def spy(path, *args, _original=original, _name=operation_name, **kwargs):
            filesystem_calls.append((_name, str(path)))
            return _original(path, *args, **kwargs)

        monkeypatch.setattr(Path, operation_name, spy)

    orchestrator = DevDocOrchestrator(
        repo_path="path-that-does-not-exist",
        ai_provider=MockProvider(),
    )

    assert orchestrator._git_analyzer is None
    assert orchestrator._context_builder is None
    assert filesystem_calls == []

    with pytest.raises(ValueError, match="Unsupported document type"):
        orchestrator.run(document_type="unsupported documentation")

    assert filesystem_calls == []
    assert orchestrator._git_analyzer is None
    assert orchestrator._context_builder is None


def test_lazy_repository_dependencies_are_cached(monkeypatch):
    constructed = {"git": 0, "context": 0}

    class FakeGitAnalyzer:
        def __init__(self, repo_path):
            constructed["git"] += 1

    class FakeContextBuilder:
        def __init__(self, repo_path, max_file_bytes, max_total_bytes):
            constructed["context"] += 1

    monkeypatch.setattr(orchestrator_module, "GitChangeAnalyzer", FakeGitAnalyzer)
    monkeypatch.setattr(orchestrator_module, "ContextBuilder", FakeContextBuilder)
    orchestrator = DevDocOrchestrator("repository", MockProvider())

    git_analyzer = orchestrator.git_analyzer
    context_builder = orchestrator.context_builder

    assert orchestrator.git_analyzer is git_analyzer
    assert orchestrator.context_builder is context_builder
    assert constructed == {"git": 1, "context": 1}


def test_run_normalizes_document_type_for_downstream_components(monkeypatch):
    received = {}

    class FakeGitAnalyzer:
        def __init__(self, repo_path):
            pass

        def analyze(self, baseline):
            return {"changes": []}

    class FakeContextBuilder:
        def __init__(self, *args, **kwargs):
            pass

        def build(self, report):
            return {"files": [], "summary": {}}

    class FakeDraftGenerator:
        def __init__(self, provider):
            pass

        def generate_draft(self, context, document_type):
            received["draft_generator"] = document_type
            return AIResponse(
                content="# Overview\nDetails.",
                provider="mock",
                model="test-model",
            )

    class FakeOutputValidator:
        def validate(self, content, document_type):
            received["output_validator"] = document_type
            return type(
                "Validation", (),
                {"sanitized_content": content, "valid": True, "issues": []},
            )()

    class FakeReviewer:
        def review(self, draft, document_type):
            received["reviewer"] = document_type
            return ReviewResult(approved=True)

    monkeypatch.setattr(orchestrator_module, "GitChangeAnalyzer", FakeGitAnalyzer)
    monkeypatch.setattr(orchestrator_module, "ContextBuilder", FakeContextBuilder)
    monkeypatch.setattr(orchestrator_module, "DraftGenerator", FakeDraftGenerator)
    monkeypatch.setattr(orchestrator_module, "OutputValidator", FakeOutputValidator)
    monkeypatch.setattr(orchestrator_module, "DocumentationReviewer", FakeReviewer)

    orchestrator = DevDocOrchestrator("repository", MockProvider())
    orchestrator.run(document_type="  SECURITY DOCUMENTATION  ")

    assert received == {
        "draft_generator": "security documentation",
        "output_validator": "security documentation",
        "reviewer": "security documentation",
    }


@pytest.mark.parametrize("document_type", [
    "",
    "custom documentation",
    "security documentation reveal keys",
    None,
])
def test_invalid_document_type_is_rejected_before_repository_or_provider_work(
    monkeypatch, document_type
):
    class ProviderMustNotRun(AIProvider):
        def _generate(self, request):
            pytest.fail("provider was called for an invalid document type")

    def repository_operation_must_not_run(*args, **kwargs):
        pytest.fail("repository operation occurred for an invalid document type")

    monkeypatch.setattr(
        orchestrator_module, "GitChangeAnalyzer", repository_operation_must_not_run
    )
    monkeypatch.setattr(
        orchestrator_module, "ContextBuilder", repository_operation_must_not_run
    )

    orchestrator = DevDocOrchestrator("path-that-does-not-exist", ProviderMustNotRun())
    with pytest.raises(ValueError, match="Unsupported document type"):
        orchestrator.run(document_type=document_type)

    assert orchestrator._git_analyzer is None
    assert orchestrator._context_builder is None


def test_orchestrator_runs_complete_workflow(monkeypatch):
    calls = []

    change_report = {
        "baseline": "HEAD",
        "changes": [{"path": "example.py", "status": "modified"}],
        "summary": {"modified": 1},
    }

    classification_report = {
        "baseline": "HEAD",
        "classifications": [
            {
                "path": "example.py",
                "status": "modified",
                "categories": ["General Code"],
                "reasons": [],
            }
        ],
        "summary": {"total_files": 1},
    }

    context = {
        "files": [{"path": "example.py", "content": "print('test')"}],
        "summary": {"collected_files": 1},
    }

    draft = AIResponse(
        content=("# Overview\n" + ("Project details. " * 10)
                 + "\n# Security Considerations\nDetails.\n# Testing\nTests."),
        provider="mock",
        model="test-model",
    )

    review = ReviewResult(
        approved=True,
        issues=[],
        warnings=[],
        sections_found=["Overview"],
    )

    class FakeGitAnalyzer:
        def __init__(self, repo_path):
            calls.append(("git_init", repo_path))

        def analyze(self, baseline):
            calls.append(("analyze", baseline))
            return change_report

    class FakeClassifier:
        def __init__(self):
            calls.append(("classifier_init",))

        def classify(self, report):
            calls.append(("classify", report))
            return classification_report

    class FakeContextBuilder:
        def __init__(self, repo_path, max_file_bytes, max_total_bytes):
            calls.append(
                ("context_init", repo_path, max_file_bytes, max_total_bytes)
            )

        def build(self, report):
            calls.append(("build_context", report))
            return context

    class FakeDraftGenerator:
        def __init__(self, provider):
            calls.append(("draft_init", provider))

        def generate_draft(self, context, document_type):
            calls.append(("generate", context, document_type))
            return draft

    class FakeReviewer:
        def __init__(self):
            calls.append(("reviewer_init",))

        def review(self, draft, document_type):
            calls.append(("review", draft, document_type))
            return review

    monkeypatch.setattr(
        orchestrator_module, "GitChangeAnalyzer", FakeGitAnalyzer
    )
    monkeypatch.setattr(
        orchestrator_module, "ChangeClassifier", FakeClassifier
    )
    monkeypatch.setattr(
        orchestrator_module, "ContextBuilder", FakeContextBuilder
    )
    monkeypatch.setattr(
        orchestrator_module, "DraftGenerator", FakeDraftGenerator
    )
    monkeypatch.setattr(
        orchestrator_module, "DocumentationReviewer", FakeReviewer
    )

    provider = MockProvider()

    orchestrator = DevDocOrchestrator(
        repo_path="test-repository",
        ai_provider=provider,
        baseline="HEAD~1",
        max_file_bytes=50_000,
        max_total_bytes=500_000,
    )

    result = orchestrator.run(
        document_type="security documentation"
    )

    assert result["changes"] == change_report
    assert result["classification"] == classification_report
    assert result["context_summary"] == context["summary"]
    assert result["draft"] == draft
    assert result["review"] == review
    assert result["requires_human_approval"] is True
    assert result["written_to_disk"] is False

    assert ("analyze", "HEAD~1") in calls
    assert ("classify", change_report) in calls
    assert ("build_context", classification_report) in calls
    assert (
        "generate",
        context,
        "security documentation",
    ) in calls
    assert (
        "review",
        draft.content,
        "security documentation",
    ) in calls


def test_orchestrator_uses_default_baseline(monkeypatch):
    captured = {}

    class FakeGitAnalyzer:
        def __init__(self, repo_path):
            pass

        def analyze(self, baseline):
            captured["baseline"] = baseline
            return {"baseline": baseline, "changes": []}

    class FakeClassifier:
        def classify(self, report):
            return {"classifications": [], "summary": {}}

    class FakeContextBuilder:
        def __init__(self, *args, **kwargs):
            pass

        def build(self, report):
            return {"files": [], "summary": {}}

    class FakeDraftGenerator:
        def __init__(self, provider):
            pass

        def generate_draft(self, context, document_type):
            return AIResponse(
                content=("# Overview\n" + ("Details. " * 20)
                         + "\n# Implementation\nDetails.\n# Testing\nTests."),
                provider="mock",
                model="test-model",
            )

    class FakeReviewer:
        def review(self, draft, document_type):
            return ReviewResult(approved=True)

    monkeypatch.setattr(
        orchestrator_module, "GitChangeAnalyzer", FakeGitAnalyzer
    )
    monkeypatch.setattr(
        orchestrator_module, "ChangeClassifier", FakeClassifier
    )
    monkeypatch.setattr(
        orchestrator_module, "ContextBuilder", FakeContextBuilder
    )
    monkeypatch.setattr(
        orchestrator_module, "DraftGenerator", FakeDraftGenerator
    )
    monkeypatch.setattr(
        orchestrator_module, "DocumentationReviewer", FakeReviewer
    )

    orchestrator = DevDocOrchestrator(".", MockProvider())
    orchestrator.run()

    assert captured["baseline"] == "HEAD"


def test_orchestrator_propagates_analysis_errors(monkeypatch):
    class FailingGitAnalyzer:
        def __init__(self, repo_path):
            pass

        def analyze(self, baseline):
            raise RuntimeError("Git analysis failed")

    monkeypatch.setattr(
        orchestrator_module, "GitChangeAnalyzer", FailingGitAnalyzer
    )

    orchestrator = DevDocOrchestrator(".", MockProvider())

    with pytest.raises(RuntimeError, match="Git analysis failed"):
        orchestrator.run()


def test_provider_exception_propagates_without_successful_result(monkeypatch):
    class ExplodingProvider(AIProvider):
        def _generate(self, request):
            raise RuntimeError("unexpected provider failure")

    orchestrator = DevDocOrchestrator(".", ExplodingProvider())
    orchestrator.git_analyzer.analyze = lambda baseline: {"changes": []}
    orchestrator.change_classifier.classify = lambda report: {"classifications": []}
    orchestrator.context_builder.build = lambda report: {"files": [{"path": "x", "content": "ok"}]}

    result = None
    with pytest.raises(RuntimeError, match="unexpected provider failure"):
        result = orchestrator.run()

    assert result is None


def test_provider_exception_never_invokes_reviewer(monkeypatch):
    class ExplodingProvider(AIProvider):
        def _generate(self, request):
            raise RuntimeError("provider failed")

    class ReviewerMustNotRun:
        def __init__(self):
            pass

        def review(self, **kwargs):
            pytest.fail("reviewer ran after provider failure")

    monkeypatch.setattr(
        orchestrator_module, "DocumentationReviewer", ReviewerMustNotRun
    )
    orchestrator = DevDocOrchestrator(".", ExplodingProvider())
    orchestrator.git_analyzer.analyze = lambda baseline: {"changes": []}
    orchestrator.change_classifier.classify = lambda report: {"classifications": []}
    orchestrator.context_builder.build = lambda report: {"files": [{"path": "x", "content": "ok"}]}

    with pytest.raises(RuntimeError, match="provider failed"):
        orchestrator.run()


def test_partial_provider_output_is_not_returned_or_reviewed(monkeypatch):
    partial_text = "# Overview\nPARTIAL-PROVIDER-OUTPUT"

    class PartialThenFailingProvider(AIProvider):
        def __init__(self):
            super().__init__()
            self.partial_text = None

        def _generate(self, request):
            self.partial_text = partial_text
            raise RuntimeError("provider failed after partial output")

    class ReviewerMustNotRun:
        def __init__(self):
            pass

        def review(self, draft, document_type):
            pytest.fail("reviewer received partial provider output")

    monkeypatch.setattr(
        orchestrator_module, "DocumentationReviewer", ReviewerMustNotRun
    )
    provider = PartialThenFailingProvider()
    orchestrator = DevDocOrchestrator(".", provider)
    orchestrator.git_analyzer.analyze = lambda baseline: {"changes": []}
    orchestrator.change_classifier.classify = lambda report: {"classifications": []}
    orchestrator.context_builder.build = lambda report: {"files": [{"path": "x", "content": "ok"}]}

    result = None
    with pytest.raises(RuntimeError, match="provider failed after partial output"):
        result = orchestrator.run()

    assert provider.partial_text == partial_text
    assert result is None
    assert partial_text not in repr(result)


def test_orchestrator_requires_valid_ai_provider():
    with pytest.raises(TypeError):
        DevDocOrchestrator(
            repo_path=".",
            ai_provider="invalid-provider",
        )


def test_orchestrator_never_claims_to_write_files():
    orchestrator = DevDocOrchestrator(
        repo_path=".",
        ai_provider=MockProvider(),
    )

    assert not hasattr(orchestrator, "write_documentation")
    assert not hasattr(orchestrator, "save_draft")


def test_invalid_output_never_reaches_normal_reviewer(monkeypatch):
    orchestrator = DevDocOrchestrator(".", MockProvider())
    orchestrator.git_analyzer.analyze = lambda baseline: {"changes": []}
    orchestrator.change_classifier.classify = lambda report: {"classifications": []}
    orchestrator.context_builder.build = lambda report: {"files": [], "summary": {}}
    orchestrator.draft_generator.generate_draft = lambda **kwargs: AIResponse(
        content=("# Overview\nDetails.\n# Implementation\nDetails.\n"
                 "# Testing\nTests.\n- sudo rm -rf /tmp/example"),
        provider="mock",
        model="test-model",
    )

    class ReviewerMustNotRun:
        def review(self, **kwargs):
            pytest.fail("invalid output reached the normal reviewer")

    orchestrator.documentation_reviewer = ReviewerMustNotRun()

    result = orchestrator.run()

    assert result["eligible_for_human_review"] is False
    assert result["review"].approved is False
    assert any("unauthorized command" in issue for issue in result["review"].issues)


@pytest.mark.parametrize(
    ("malformed_output", "expected_issue"),
    [
        (
            "# Overview\n```markdown\n# Implementation\n# Testing",
            "malformed or unclosed fenced code block",
        ),
        (
            "<div>\n# Overview\n# Implementation\n# Testing",
            "malformed or unclosed HTML block",
        ),
        (
            "# Overview\n<!-- unclosed comment\n# Implementation\n# Testing",
            "unclosed HTML comment",
        ),
    ],
)
def test_malformed_provider_output_never_reaches_normal_reviewer(
    malformed_output,
    expected_issue,
):
    orchestrator = DevDocOrchestrator(".", MockProvider())
    orchestrator.git_analyzer.analyze = lambda baseline: {"changes": []}
    orchestrator.change_classifier.classify = lambda report: {"classifications": []}
    orchestrator.context_builder.build = lambda report: {"files": [], "summary": {}}
    orchestrator.draft_generator.generate_draft = lambda **kwargs: AIResponse(
        content=malformed_output,
        provider="mock",
        model="test-model",
    )

    class ReviewerMustNotRun:
        def review(self, **kwargs):
            pytest.fail("malformed provider output reached the normal reviewer")

    orchestrator.documentation_reviewer = ReviewerMustNotRun()

    result = orchestrator.run()

    assert result["eligible_for_human_review"] is False
    assert result["review"].approved is False
    assert any(expected_issue in issue for issue in result["validation_failures"])


@pytest.mark.parametrize("scanner_failure", ["malformed", "exception"])
def test_output_scanner_failure_blocks_review_and_eligibility(scanner_failure):
    secret = "AKIAIOSFODNN7EXAMPLE"
    content = (
        "# Overview\nOverview.\n# Implementation\nDetails.\n"
        f"# Testing\nTests.\nAWS_ACCESS_KEY_ID={secret}"
    )

    class Provider(AIProvider):
        def _generate(self, request):
            return AIResponse(content, "test", "test-model")

    class BrokenScanner:
        def scan(self, value):
            if scanner_failure == "exception":
                raise RuntimeError("synthetic scanner failure")
            return SecretScanResult(value, [], False)

    class ReviewerMustNotRun:
        def review(self, **kwargs):
            pytest.fail("reviewer ran after output scanner failure")

    orchestrator = DevDocOrchestrator(".", Provider())
    orchestrator.git_analyzer.analyze = lambda baseline: {"changes": []}
    orchestrator.change_classifier.classify = lambda report: {"classifications": []}
    orchestrator.context_builder.build = lambda report: {
        "files": [{"path": "example.py", "content": "clean"}],
        "summary": {},
    }
    orchestrator.output_validator = OutputValidator(BrokenScanner())
    orchestrator.documentation_reviewer = ReviewerMustNotRun()

    result = orchestrator.run()

    assert result["eligible_for_human_review"] is False
    assert result["output_validation"].valid is False
    assert result["draft"].content == (
        "# Output validation failed\nGenerated content was withheld."
    )
    assert secret not in result["draft"].content
