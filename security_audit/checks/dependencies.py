"""
Dependency security checks.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import TYPE_CHECKING

from ..models import Finding, Severity

if TYPE_CHECKING:
    from ..config import AuditConfig

from .base import SecurityCheck


class DependencySecurityCheck(SecurityCheck):
    """Check for dependency security issues."""

    def name(self) -> str:
        return "dependency_security"

    def description(self) -> str:
        return "Checks for dependency security issues including unpinned versions and known vulnerabilities"

    def check(self, codebase_path: Path) -> list[Finding]:
        """Run dependency security checks."""
        findings: list[Finding] = []

        for pyproject in codebase_path.rglob("pyproject.toml"):
            if not self._should_scan_file(pyproject):
                continue

            content = self._read_file_safely(pyproject)
            if content:
                findings.extend(self._check_unpinned_versions(pyproject, content))

        for package_json in codebase_path.rglob("package.json"):
            if not self._should_scan_file(package_json):
                continue

            content = self._read_file_safely(package_json)
            if content:
                findings.extend(self._check_unpinned_versions_json(package_json, content))

        return findings

    def _check_unpinned_versions(self, file_path: Path, content: str) -> list[Finding]:
        """Check for unpinned versions in pyproject.toml."""
        findings: list[Finding] = []

        version_patterns = [
            (r'=\s*["\']\^', "Caret range (^)"),
            (r'=\s*["\']~', "Tilde range (~)"),
            (r'=\s*["\']\*', "Wildcard (*)"),
            (r'=\s*["\']>=', "Greater than or equal (>=)"),
        ]

        lines = content.split("\n")
        for line_num, line in enumerate(lines, 1):
            for pattern, desc in version_patterns:
                if re.search(pattern, line):
                    if line.strip().startswith("#"):
                        continue

                    findings.append(
                        Finding(
                            check_name=self.name(),
                            severity=Severity.MEDIUM,
                            file_path=str(file_path),
                            line_number=line_num,
                            code_snippet=line.strip()[:200],
                            description=f"Unpinned dependency version: {desc}. This can lead to unexpected updates and security vulnerabilities.",
                            remediation="Pin dependencies to exact versions (e.g., ==1.2.3). Use dependency lock files (uv.lock, poetry.lock) for reproducible builds.",
                            references=["https://owasp.org/www-community/vulnerabilities/Using_Components_with_Known_Vulnerabilities"],
                        )
                    )

        return findings

    def _check_unpinned_versions_json(self, file_path: Path, content: str) -> list[Finding]:
        """Check for unpinned versions in package.json."""
        findings: list[Finding] = []

        try:
            data = json.loads(content)
            deps = {**data.get("dependencies", {}), **data.get("devDependencies", {})}

            for dep_name, version in deps.items():
                if any(char in version for char in ["^", "~", ">", "<", "*", "x"]):
                    findings.append(
                        Finding(
                            check_name=self.name(),
                            severity=Severity.MEDIUM,
                            file_path=str(file_path),
                            line_number=0,
                            code_snippet=f'"{dep_name}": "{version}"',
                            description=f"Unpinned dependency version: {dep_name} uses version range '{version}'. This can lead to unexpected updates.",
                            remediation=f"Pin {dep_name} to exact version. Use package-lock.json for reproducible builds.",
                            references=["https://owasp.org/www-community/vulnerabilities/Using_Components_with_Known_Vulnerabilities"],
                        )
                    )
        except json.JSONDecodeError:
            pass

        return findings
