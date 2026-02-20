"""
Base classes for compliance standards.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass


@dataclass
class StandardCategory:
    """A category within a compliance standard."""

    id: str  # e.g., "A01:2021", "CWE-79"
    name: str
    description: str
    patterns: list[dict[str, str]]  # List of check patterns that map to this category


class ComplianceStandard(ABC):
    """Base class for compliance standards."""

    @abstractmethod
    def get_categories(self) -> list[StandardCategory]:
        """Get all categories for this standard."""
        pass

    @abstractmethod
    def map_finding(self, check_name: str, description: str) -> list[str]:
        """
        Map a finding to standard categories.

        Args:
            check_name: Name of the check that found the issue
            description: Description of the finding

        Returns:
            List of category IDs this finding maps to
        """
        pass
