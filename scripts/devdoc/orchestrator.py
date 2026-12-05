

"""Coordinate the DevDoc documentation workflow."""

from dataclasses import replace

from scripts.devdoc.change_classifier import ChangeClassifier
from scripts.devdoc.context_builder import ContextBuilder
from scripts.devdoc.documentation_reviewer import DocumentationReviewer
from scripts.devdoc.draft_generator import DraftGenerator
from scripts.devdoc.git_analyzer import GitChangeAnalyzer
from scripts.devdoc.output_validator import OutputValidator
from scripts.devdoc.documentation_reviewer import ReviewResult
from scripts.devdoc.document_types import validate_document_type


class DevDocOrchestrator:
    """Coordinate change analysis, context building, drafting, and review."""

    def __init__(
        self,
        repo_path,
        ai_provider,
        baseline="HEAD",
        max_file_bytes=100_000,
        max_total_bytes=1_000_000,
    ):
        self.repo_path = repo_path
        self.baseline = baseline
        self._git_analyzer = None
        self._context_builder = None
        self.max_file_bytes = max_file_bytes
        self.max_total_bytes = max_total_bytes
        self.change_classifier = ChangeClassifier()
        self.draft_generator = DraftGenerator(ai_provider)
        self.documentation_reviewer = DocumentationReviewer()
        self.output_validator = OutputValidator()

    @property
    def git_analyzer(self):
        if self._git_analyzer is None:
            self._git_analyzer = GitChangeAnalyzer(self.repo_path)
        return self._git_analyzer

    @git_analyzer.setter
    def git_analyzer(self, analyzer):
        self._git_analyzer = analyzer

    @property
    def context_builder(self):
        if self._context_builder is None:
            self._context_builder = ContextBuilder(
                self.repo_path,
                max_file_bytes=self.max_file_bytes,
                max_total_bytes=self.max_total_bytes,
            )
        return self._context_builder

    @context_builder.setter
    def context_builder(self, builder):
        self._context_builder = builder

    def run(self, document_type="technical documentation"):
        """Run the workflow and return drafts for human review."""

        document_type = validate_document_type(document_type)

        # Step 1: Detect repository changes.
        change_report = self.git_analyzer.analyze(
            baseline=self.baseline
        )

        # Step 2: Classify detected changes.
        classification_report = self.change_classifier.classify(
            change_report
        )

        # Step 3: Build safe project context.
        context = self.context_builder.build(
            classification_report
        )

        # Step 4: Generate a documentation draft.
        draft = self.draft_generator.generate_draft(
            context=context,
            document_type=document_type,
        )

        # Step 5: Inspect provider output before allowing it into human review.
        output_validation = self.output_validator.validate(
            content=draft.content,
            document_type=document_type,
        )
        if output_validation.sanitized_content != draft.content:
            draft = replace(draft, content=output_validation.sanitized_content)

        # Security or integrity failures block the ordinary review path.
        eligible_for_human_review = output_validation.valid is True
        if eligible_for_human_review:
            review = self.documentation_reviewer.review(
                draft=draft.content,
                document_type=document_type,
            )
        else:
            review = ReviewResult(
                approved=False,
                issues=list(output_validation.issues),
                warnings=[],
                sections_found=[],
            )

        # Step 6: Return results without modifying project files.
        return {
            "changes": change_report,
            "classification": classification_report,
            "context_summary": context.get("summary", {}),
            "draft": draft,
            "review": review,
            "output_validation": output_validation,
            "eligible_for_human_review": eligible_for_human_review,
            "validation_failures": list(output_validation.issues),
            "requires_human_approval": True,
            "written_to_disk": False,
        }
