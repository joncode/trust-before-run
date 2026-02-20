"""
Filesystem security checks.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import TYPE_CHECKING

from ..models import Finding, Severity

if TYPE_CHECKING:
    from ..config import AuditConfig

from .base import SecurityCheck


class FilesystemSecurityCheck(SecurityCheck):
    """Check for filesystem security issues."""

    def name(self) -> str:
        return "filesystem_security"

    def description(self) -> str:
        return "Checks for filesystem security issues including path traversal vulnerabilities and unsafe file operations"

    def check(self, codebase_path: Path) -> list[Finding]:
        """Run filesystem security checks."""
        findings: list[Finding] = []

        for py_file in codebase_path.rglob("*.py"):
            if not self._should_scan_file(py_file):
                continue

            content = self._read_file_safely(py_file)
            if not content:
                continue

            findings.extend(self._check_path_traversal(py_file, content))
            findings.extend(self._check_unsafe_file_operations(py_file, content))

        return findings

    def _check_path_traversal(self, file_path: Path, content: str) -> list[Finding]:
        """Check for path traversal vulnerabilities."""
        findings: list[Finding] = []

        file_ops = [
            r"open\s*\(",
            r"Path\s*\(",
            r"os\.path\.join\s*\(",
        ]

        lines = content.split("\n")
        for line_num, line in enumerate(lines, 1):
            for pattern in file_ops:
                if re.search(pattern, line):
                    context_start = max(0, line_num - 10)
                    context_end = min(len(lines), line_num + 5)
                    context = "\n".join(lines[context_start:context_end])

                    has_validation = any(
                        keyword in context.lower()
                        for keyword in ["validate", "sanitize", "secure_path", "commonpath", "resolve"]
                    )

                    has_dangerous_pattern = any(pattern in line for pattern in ["..", "~", "/etc", "/home"])

                    if has_dangerous_pattern and not has_validation:
                        findings.append(
                            Finding(
                                check_name=self.name(),
                                severity=Severity.HIGH,
                                file_path=str(file_path),
                                line_number=line_num,
                                code_snippet=line.strip()[:200],
                                description="Potential path traversal vulnerability. File operation uses user input without proper validation.",
                                remediation="Validate and sanitize all file paths. Use os.path.commonpath() to ensure paths stay within allowed directories.",
                                references=["https://owasp.org/www-community/attacks/Path_Traversal"],
                            )
                        )

        return findings

    def _check_unsafe_file_operations(self, file_path: Path, content: str) -> list[Finding]:
        """Check for unsafe file operations."""
        findings: list[Finding] = []

        chmod_pattern = r"os\.chmod\s*\([^,]+,\s*0o?[0-7]*[67]"
        lines = content.split("\n")
        for line_num, line in enumerate(lines, 1):
            if re.search(chmod_pattern, line):
                findings.append(
                    Finding(
                        check_name=self.name(),
                        severity=Severity.MEDIUM,
                        file_path=str(file_path),
                        line_number=line_num,
                        code_snippet=line.strip()[:200],
                        description="File permission set to world-writable (mode 6 or 7). This allows any user to modify the file.",
                        remediation="Use more restrictive permissions (e.g., 0o600 for user-only read/write).",
                        references=["https://owasp.org/www-community/vulnerabilities/Insecure_File_Permissions"],
                    )
                )

        return findings
