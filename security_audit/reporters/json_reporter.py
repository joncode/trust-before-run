"""
JSON report generator.
"""

import json

from .base import Reporter
from ..models import AuditReport


class JSONReporter(Reporter):
    """Generate JSON reports."""

    def generate(self, report: AuditReport) -> str:
        """Generate JSON report."""
        return json.dumps(report.to_dict(), indent=2)
