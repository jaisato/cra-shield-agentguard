"""Outbound Hexagonal Ports for CRA evidence generation."""

from __future__ import annotations

from typing import Any, Protocol


class SchemaValidatorPort(Protocol):
    """Port validating generated cra-evidence.json against the JSON Schema contract."""

    def validate(self, payload: dict[str, Any]) -> list[str]: ...
