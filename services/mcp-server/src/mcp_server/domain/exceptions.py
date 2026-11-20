"""Domain exceptions for the Enterprise Tools bounded context."""

from __future__ import annotations


class DomainError(Exception):
    """Base exception for domain invariant violations."""


class InvalidInputError(DomainError):
    """Raised when a value object or domain command receives invalid input."""


class EntityNotFoundError(DomainError):
    """Raised when a requested domain entity cannot be located."""


class UnsupportedToolError(DomainError):
    """Raised when a caller requests an unknown MCP tool."""


class SqlSafetyViolationError(DomainError):
    """Raised when a read-only SQL query violates read-only safety invariants."""
