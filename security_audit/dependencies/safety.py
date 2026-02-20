"""
safety integration for dependency vulnerability scanning.
"""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import TYPE_CHECKING

from ..models import Finding, Severity

if TYPE_CHECKING:
    from ..config import AuditConfig

try:
    from safety import safety

    HAS_SAFETY = True
except ImportError:
    HAS_SAFETY = False


class SafetyScanner:
    """Scanner using safety."""

    def __init__(self, config: AuditConfig):
        """Initialize safety scanner."""
        self.config = config

    def scan(self, codebase_path: Path) -> list[Finding]:
        """
        Scan dependencies using safety.

        Args:
            codebase_path: Path to codebase root

        Returns:
            List of vulnerability findings
        """
        findings: list[Finding] = []

        if not HAS_SAFETY:
            # Try running safety as subprocess
            return self._scan_via_subprocess(codebase_path)

        # Use safety library if available
        try:
            # Safety API usage
            from safety.safety import check

            # Find requirements files
            req_files = list(codebase_path.rglob("requirements*.txt"))
            if not req_files:
                return findings

            for req_file in req_files:
                with req_file.open() as f:
                    packages = [line.strip() for line in f if line.strip() and not line.startswith("#")]

                vulns = check(packages=packages)
                for vuln in vulns:
                    findings.append(
                        Finding(
                            check_name="dependency_vulnerability",
                            severity=Severity.HIGH,
                            file_path=str(req_file),
                            line_number=0,
                            code_snippet=vuln.package,
                            description=f"Vulnerability in {vuln.package}: {vuln.vulnerability_id}",
                            remediation=f"Upgrade {vuln.package} to {vuln.spec}",
                            references=[vuln.vulnerability_id],
                        )
                    )
        except Exception:
            # Fallback to subprocess
            return self._scan_via_subprocess(codebase_path)

        return findings

    def _scan_via_subprocess(self, codebase_path: Path) -> list[Finding]:
        """Scan using safety subprocess."""
        findings: list[Finding] = []

        try:
            result = subprocess.run(
                ["safety", "check", "--json"],
                cwd=codebase_path,
                capture_output=True,
                text=True,
                timeout=60,
            )

            if result.returncode != 0 and result.stdout:
                data = json.loads(result.stdout)
                for vuln in data:
                    findings.append(
                        Finding(
                            check_name="dependency_vulnerability",
                            severity=Severity.HIGH,
                            file_path=str(codebase_path / "requirements.txt"),
                            line_number=0,
                            code_snippet=vuln.get("package", "unknown"),
                            description=f"Vulnerability in {vuln.get('package', 'unknown')}: {vuln.get('vulnerability_id', 'unknown')}",
                            remediation=f"Upgrade to fixed version",
                            references=[vuln.get("vulnerability_id", "")] if vuln.get("vulnerability_id") else [],
                        )
                    )
        except (subprocess.TimeoutExpired, FileNotFoundError, json.JSONDecodeError):
            # safety not available or failed
            pass

        return findings
