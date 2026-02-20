"""
Base reporter class.
"""

from __future__ import annotations

from abc import ABC, abstractmethod

from ..models import AuditReport


class Reporter(ABC):
    """Base class for report generators."""

    @abstractmethod
    def generate(self, report: AuditReport) -> str:
        """
        Generate report from audit results.

        Args:
            report: Audit report with findings

        Returns:
            Report as string
        """
        pass
