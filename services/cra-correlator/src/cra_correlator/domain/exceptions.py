"""Domain exceptions for CRA/NIS2 Surveillance & VEX Governance."""

from __future__ import annotations


class DomainError(Exception):
    """Base domain exception."""


class InvalidInputError(DomainError):
    """Raised when a domain value object or command violates invariants."""


class ReleaseNotFoundError(DomainError):
    """Raised when a product release cannot be found."""


class IncidentNotFoundError(DomainError):
    """Raised when a CRA incident cannot be found."""


class IntelFeedUnavailableError(DomainError):
    """Raised when ALL active KEV intelligence sources fail simultaneously."""
