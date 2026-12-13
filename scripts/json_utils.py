"""Shared strict JSON parsing helpers for documentation tools."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any


class DuplicateJSONKeyError(ValueError):
    """Raised when a JSON object repeats a property name."""


def reject_duplicate_json_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Build a JSON object while rejecting duplicate keys at every depth."""

    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise DuplicateJSONKeyError(f"Duplicate JSON key: {key}")
        result[key] = value
    return result


def load_json_file(path: Path) -> Any:
    """Load UTF-8 JSON with a BOM accepted and duplicate keys rejected."""

    return json.loads(
        path.read_text(encoding="utf-8-sig"),
        object_pairs_hook=reject_duplicate_json_keys,
    )
