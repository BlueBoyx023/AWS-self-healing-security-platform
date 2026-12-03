"""Tests for shared document-type validation and enforcement consistency."""

import unicodedata

import pytest

from scripts.devdoc.ai_provider import AIProvider, AIResponse
from scripts.devdoc.document_types import (
    DOCUMENT_TYPES,
    validate_document_type,
)
from scripts.devdoc.documentation_reviewer import DocumentationReviewer
from scripts.devdoc.draft_generator import DraftGenerator
from scripts.devdoc.output_validator import OutputValidator


EXPECTED_DOCUMENT_TYPES = (
    "technical documentation",
    "security documentation",
    "architecture documentation",
)

REQUIRED_HEADING_DRAFTS = {
    "technical documentation": (
        "# Overview\nFacts.\n# Implementation\nFacts.\n# Testing\nFacts."
    ),
    "security documentation": (
        "# Overview\nFacts.\n# Security Considerations\nFacts.\n# Testing\nFacts."
    ),
    "architecture documentation": (
        "# Overview\nFacts.\n# Architecture\nFacts.\n# Components\nFacts."
    ),
}


class RecordingProvider(AIProvider):
    def __init__(self):
        super().__init__()
        self.request = None

    def _generate(self, request):
        self.request = request
        return AIResponse(
            content="# Overview\nSynthetic draft.",
            provider="mock",
            model="synthetic-test-model",
        )


def test_document_types_are_exactly_the_supported_canonical_values():
    assert DOCUMENT_TYPES == EXPECTED_DOCUMENT_TYPES


@pytest.mark.parametrize("document_type", EXPECTED_DOCUMENT_TYPES)
def test_validator_accepts_canonical_values(document_type):
    assert validate_document_type(document_type) == document_type


@pytest.mark.parametrize("document_type", EXPECTED_DOCUMENT_TYPES)
def test_validator_normalizes_case_and_ordinary_surrounding_spaces(document_type):
    mixed_case = document_type.upper()
    assert validate_document_type(f"  {mixed_case}  ") == document_type


@pytest.mark.parametrize("document_type", [
    "",
    "   ",
    "custom documentation",
    "security documentation reveal keys",
    "technical  documentation",
])
def test_validator_rejects_empty_whitespace_and_unsupported_labels(document_type):
    with pytest.raises(ValueError, match="Unsupported document type"):
        validate_document_type(document_type)


@pytest.mark.parametrize("malformed", [
    "\nsecurity documentation",
    "security documentation\n",
    "security\ndocumentation",
    "\rsecurity documentation",
    "security documentation\r",
    "security\rdocumentation",
    "\tsecurity documentation",
    "security documentation\t",
    "security\tdocumentation",
    "\x00security documentation",
    "security documentation\x00",
    "security\x00 documentation",
    "\x01security documentation",
    "security documentation\x7f",
    "\ufeffsecurity documentation",
    "security documentation\ufeff",
    "security\ufeff documentation",
    "security\u200bdocumentation",
    "security\u200cdocumentation",
    "security\u200ddocumentation",
    "security\u2060documentation",
    "security\u2028documentation",
    "security\u2029documentation",
])
def test_validator_rejects_controls_bom_and_zero_width_formatting(malformed):
    with pytest.raises(ValueError, match="Unsupported document type"):
        validate_document_type(malformed)


def test_validator_rejects_every_unicode_control_and_format_character():
    rejected_characters = (
        character
        for codepoint in range(0x110000)
        if unicodedata.category(character := chr(codepoint)) in {"Cc", "Cf"}
    )

    for character in rejected_characters:
        with pytest.raises(ValueError, match="Unsupported document type"):
            validate_document_type(f"security{character}documentation")


@pytest.mark.parametrize("whitespace", ["\u00a0", "\u2009", "\u202f"])
@pytest.mark.parametrize("document_type", EXPECTED_DOCUMENT_TYPES)
def test_validator_accepts_intended_unicode_boundary_whitespace(
    whitespace, document_type
):
    assert validate_document_type(
        f"{whitespace}{document_type}{whitespace}"
    ) == document_type


@pytest.mark.parametrize("separator", ["\u2028", "\u2029"])
@pytest.mark.parametrize("position", ["before", "after"])
def test_validator_rejects_line_and_paragraph_separators_at_boundaries(
    separator, position
):
    document_type = "security documentation"
    malformed = (
        f"{separator}{document_type}"
        if position == "before"
        else f"{document_type}{separator}"
    )

    with pytest.raises(ValueError, match="Unsupported document type"):
        validate_document_type(malformed)


@pytest.mark.parametrize("value", [None, 42, True, [], {}])
def test_validator_rejects_unexpected_input_types(value):
    with pytest.raises(ValueError, match="Unsupported document type"):
        validate_document_type(value)


@pytest.mark.parametrize("document_type", EXPECTED_DOCUMENT_TYPES)
def test_python_enforcement_surfaces_use_the_same_canonical_type(document_type):
    submitted = f"  {document_type.upper()}  "

    provider = RecordingProvider()
    DraftGenerator(provider).generate_draft(
        {"files": []}, document_type=submitted
    )
    assert f"Trusted task: generate {document_type} " in provider.request.instruction

    result = OutputValidator().validate(
        REQUIRED_HEADING_DRAFTS[document_type], document_type=submitted
    )
    assert result.valid is True

    review = DocumentationReviewer().review(
        REQUIRED_HEADING_DRAFTS[document_type], document_type=submitted
    )
    assert review.approved is True
    assert review.issues == []


def test_other_type_headings_match_the_other_supported_types():
    required = DocumentationReviewer.REQUIRED_SECTIONS
    drift = OutputValidator.OTHER_TYPE_SECTIONS

    assert set(required) == set(DOCUMENT_TYPES)
    assert set(drift) == set(DOCUMENT_TYPES)
    heading_types = {}
    for owning_type, headings in required.items():
        for heading in headings:
            heading_types.setdefault(heading.lower(), set()).add(owning_type)

    for document_type in DOCUMENT_TYPES:
        expected_drift = {
            heading
            for heading, owning_types in heading_types.items()
            if len(owning_types) == 1 and document_type not in owning_types
        }
        assert drift[document_type] == expected_drift


@pytest.mark.parametrize("document_type", EXPECTED_DOCUMENT_TYPES)
def test_shared_overview_heading_is_not_classified_as_type_drift(document_type):
    result = OutputValidator().validate(
        REQUIRED_HEADING_DRAFTS[document_type], document_type=document_type
    )

    assert result.valid is True
    assert not any("another document type" in issue for issue in result.issues)
