"""
Privacy and data collection security checks.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import TYPE_CHECKING

from ..models import Finding, Severity

if TYPE_CHECKING:
    from ..config import AuditConfig

from .base import SecurityCheck


class PrivacySecurityCheck(SecurityCheck):
    """Check for privacy and data collection issues."""

    def name(self) -> str:
        return "privacy_security"

    def description(self) -> str:
        return "Checks for privacy and data collection issues including telemetry and PII exposure"

    def check(self, codebase_path: Path) -> list[Finding]:
        """Run privacy security checks."""
        findings: list[Finding] = []

        for py_file in codebase_path.rglob("*.py"):
            if not self._should_scan_file(py_file):
                continue

            content = self._read_file_safely(py_file)
            if not content:
                continue

            findings.extend(self._check_pii_logging(py_file, content))

        return findings

    def _check_pii_logging(self, file_path: Path, content: str) -> list[Finding]:
        """Check for PII in logs."""
        findings: list[Finding] = []

        pii_patterns = [
            (r'logger\.(info|debug|warning|error)\s*\([^)]*email', "Email"),
            (r'logger\.(info|debug|warning|error)\s*\([^)]*password', "Password"),
        ]

        lines = content.split("\n")
        for line_num, line in enumerate(lines, 1):
            for pattern, pii_type in pii_patterns:
                if re.search(pattern, line, re.IGNORECASE):
                    findings.append(
                        Finding(
                            check_name=self.name(),
                            severity=Severity.HIGH,
                            file_path=str(file_path),
                            line_number=line_num,
                            code_snippet=line.strip()[:200],
                            description=f"Potential {pii_type} logging. PII should never be logged as it may violate privacy regulations.",
                            remediation="Remove PII from logs or use masking/redaction. Log only identifiers or hashes, not actual PII values.",
                            references=["https://owasp.org/www-community/vulnerabilities/Privacy_Violation"],
                        )
                    )

        return findings
