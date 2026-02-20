"""
Command execution security checks.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import TYPE_CHECKING

from ..models import Finding, Severity

if TYPE_CHECKING:
    from ..config import AuditConfig

from .base import SecurityCheck


class CommandExecutionSecurityCheck(SecurityCheck):
    """Check for command execution security issues."""

    def name(self) -> str:
        return "command_execution_security"

    def description(self) -> str:
        return "Checks for command execution security issues including shell injection vulnerabilities"

    def check(self, codebase_path: Path) -> list[Finding]:
        """Run command execution security checks."""
        findings: list[Finding] = []

        for py_file in codebase_path.rglob("*.py"):
            if not self._should_scan_file(py_file):
                continue

            content = self._read_file_safely(py_file)
            if not content:
                continue

            findings.extend(self._check_shell_injection(py_file, content))
            findings.extend(self._check_missing_timeouts(py_file, content))

        return findings

    def _check_shell_injection(self, file_path: Path, content: str) -> list[Finding]:
        """Check for shell injection vulnerabilities."""
        findings: list[Finding] = []

        shell_pattern = r"subprocess\.(run|call|Popen)\s*\([^)]*shell\s*=\s*True"
        lines = content.split("\n")
        for line_num, line in enumerate(lines, 1):
            if re.search(shell_pattern, line):
                context_start = max(0, line_num - 10)
                context_end = min(len(lines), line_num + 5)
                context = "\n".join(lines[context_start:context_end])

                has_validation = any(
                    keyword in context.lower()
                    for keyword in ["validate", "sanitize", "whitelist", "shlex.quote"]
                )

                is_user_input = any(
                    keyword in context.lower()
                    for keyword in ["input(", "argv", "request", "parameter", "arg"]
                )

                severity = Severity.CRITICAL if is_user_input and not has_validation else Severity.HIGH

                findings.append(
                    Finding(
                        check_name=self.name(),
                        severity=severity,
                        file_path=str(file_path),
                        line_number=line_num,
                        code_snippet=line.strip()[:200],
                        description="subprocess called with shell=True. This is vulnerable to shell injection if command contains user input.",
                        remediation="Use shell=False and pass command as list: subprocess.run(['cmd', 'arg'], shell=False). If shell=True is necessary, use shlex.quote() to sanitize all arguments.",
                        references=["https://owasp.org/www-community/attacks/Command_Injection"],
                    )
                )

        return findings

    def _check_missing_timeouts(self, file_path: Path, content: str) -> list[Finding]:
        """Check for subprocess calls without timeouts."""
        findings: list[Finding] = []

        subprocess_pattern = r"subprocess\.(run|call|Popen)\s*\("
        lines = content.split("\n")
        for line_num, line in enumerate(lines, 1):
            if re.search(subprocess_pattern, line):
                context_start = max(0, line_num - 1)
                context_end = min(len(lines), line_num + 5)
                context = "\n".join(lines[context_start:context_end])

                if "timeout" not in context.lower():
                    findings.append(
                        Finding(
                            check_name=self.name(),
                            severity=Severity.MEDIUM,
                            file_path=str(file_path),
                            line_number=line_num,
                            code_snippet=line.strip()[:200],
                            description="subprocess call without timeout. This can lead to hanging processes and resource exhaustion.",
                            remediation="Add timeout parameter: subprocess.run(..., timeout=60)",
                            references=["https://docs.python.org/3/library/subprocess.html#subprocess.run"],
                        )
                    )

        return findings
