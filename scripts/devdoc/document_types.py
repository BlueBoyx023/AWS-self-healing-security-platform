"""Supported document types shared across the DevDoc workflow."""

import unicodedata

DOCUMENT_TYPES = (
    "technical documentation",
    "security documentation",
    "architecture documentation",
)


def validate_document_type(document_type: str) -> str:
    """Return a canonical document type or reject unsupported labels."""

    if not isinstance(document_type, str):
        raise ValueError("Unsupported document type.")

    # Control and formatting characters can obscure or alter the supplied
    # label. Reject them instead of stripping them into an accepted value.
    if any(
        unicodedata.category(character) in {"Cc", "Cf", "Zl", "Zp"}
        for character in document_type
    ):
        raise ValueError("Unsupported document type.")

    normalized = document_type.strip().lower()
    if normalized not in DOCUMENT_TYPES:
        raise ValueError(
            "Unsupported document type. Choose one of: "
            + ", ".join(DOCUMENT_TYPES)
            + "."
        )
    return normalized
