"""
Credential and secret management security checks.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import TYPE_CHECKING

from ..models import Finding, Severity

if TYPE_CHECKING:
    from ..config import AuditConfig

from .base import SecurityCheck


class CredentialSecurityCheck(SecurityCheck):
    """Check for credential and secret management issues."""

    def name(self) -> str:
        return "credential_security"

    def description(self) -> str:
        return "Checks for credential and secret management issues including hardcoded secrets and insecure storage"

    def check(self, codebase_path: Path) -> list[Finding]:
        """Run credential security checks."""
        findings: list[Finding] = []

        for py_file in codebase_path.rglob("*.py"):
            if not self._should_scan_file(py_file):
                continue

            content = self._read_file_safely(py_file)
            if not content:
                continue

            findings.extend(self._check_hardcoded_secrets(py_file, content))

        return findings

    def _check_hardcoded_secrets(self, file_path: Path, content: str) -> list[Finding]:
        """Check for hardcoded secrets."""
        findings: list[Finding] = []

        secret_patterns = [
            (r'["\'](?:sk|pk|AKIA|ghp_|gho_|ghu_|ghs_|ghr_)[a-zA-Z0-9_]{20,}["\']', "API key/token"),
            (r'["\']password\s*[:=]\s*["\'][^"\']+["\']', "Password"),
            (r'["\']secret\s*[:=]\s*["\'][^"\']+["\']', "Secret"),
        ]

        lines = content.split("\n")
        for line_num, line in enumerate(lines, 1):
            for pattern, secret_type in secret_patterns:
                if re.search(pattern, line, re.IGNORECASE):
                    stripped = line.strip()
                    if stripped.startswith("#") or "example" in line.lower() or "TODO" in line:
                        continue

                    findings.append(
                        Finding(
                            check_name=self.name(),
                            severity=Severity.CRITICAL,
                            file_path=str(file_path),
                            line_number=line_num,
                            code_snippet=line.strip()[:200],
                            description=f"Potential hardcoded {secret_type} found. Secrets should never be hardcoded in source code.",
                            remediation="Move secret to environment variable or secure credential store. Use os.getenv() or a credential management system.",
                            references=["https://owasp.org/www-community/vulnerabilities/Use_of_hard-coded_cryptographic_key"],
                        )
                    )

        return findings
