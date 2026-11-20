"""JSON Schema Draft 2020-12 validator adapter for cra-evidence.json."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator


class JsonSchemaEvidenceValidator:
    """Validates generated cra-evidence.json against schemas/cra-evidence.schema.json."""

    def __init__(self, schema_path: Path) -> None:
        self._schema: dict[str, Any] = json.loads(schema_path.read_text(encoding="utf-8"))
        Draft202012Validator.check_schema(self._schema)
        self._validator = Draft202012Validator(
            self._schema, format_checker=Draft202012Validator.FORMAT_CHECKER
        )

    def validate(self, payload: dict[str, Any]) -> list[str]:
        errors = sorted(
            self._validator.iter_errors(payload),
            key=lambda err: ([str(seg) for seg in err.path], err.message),
        )
        return [err.message for err in errors]
