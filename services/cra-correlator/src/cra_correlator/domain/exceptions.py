"""Domain exceptions for CRA/NIS2 Surveillance & VEX Governance."""

from __future__ import annotations


class DomainError(Exception):
    """Base domain exception."""


class InvalidInputError(DomainError):
    """Raised when a domain value object or command violates invariants."""


class IncidentNotFoundError(DomainError):
    """Raised when a CRA incident cannot be found."""


class IntelFeedError(DomainError):
    """Raised when an external vulnerability intelligence feed fails or returns invalid data."""


class IntelFeedUnavailableError(IntelFeedError):
    """Raised when ALL active KEV intelligence sources fail simultaneously."""


class IssueTrackerError(DomainError):
    """Raised when creating or updating a CRA Article 14 tracking issue fails."""
