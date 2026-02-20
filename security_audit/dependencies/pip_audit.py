"""
pip-audit integration for dependency vulnerability scanning.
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
    import pip_audit

    HAS_PIP_AUDIT = True
except ImportError:
    HAS_PIP_AUDIT = False


class PipAuditScanner:
    """Scanner using pip-audit."""

    def __init__(self, config: AuditConfig):
        """Initialize pip-audit scanner."""
        self.config = config

    def scan(self, codebase_path: Path) -> list[Finding]:
        """
        Scan dependencies using pip-audit.

        Args:
            codebase_path: Path to codebase root

        Returns:
            List of vulnerability findings
        """
        findings: list[Finding] = []

        if not HAS_PIP_AUDIT:
            # Try running pip-audit as subprocess
            return self._scan_via_subprocess(codebase_path)

        # Use pip-audit library if available
        try:
            from pip_audit.audit import AuditSource, Auditor
            from pip_audit.source import PipSource

            source = PipSource(codebase_path)
            auditor = Auditor(source)
            vulns = auditor.audit()

            for vuln in vulns:
                findings.append(
                    Finding(
                        check_name="dependency_vulnerability",
                        severity=Severity.HIGH,
                        file_path=str(codebase_path / "pyproject.toml"),
                        line_number=0,
                        code_snippet=f"{vuln.name}=={vuln.installed_version}",
                        description=f"Vulnerability in {vuln.name} {vuln.installed_version}: {vuln.description}",
                        remediation=f"Upgrade {vuln.name} to {vuln.fixed_versions[0] if vuln.fixed_versions else 'latest version'}",
                        references=[vuln.id] if hasattr(vuln, "id") else [],
                    )
                )
        except Exception:
            # Fallback to subprocess
            return self._scan_via_subprocess(codebase_path)

        return findings

    def _scan_via_subprocess(self, codebase_path: Path) -> list[Finding]:
        """Scan using pip-audit subprocess."""
        findings: list[Finding] = []

        try:
            result = subprocess.run(
                ["pip-audit", "--format", "json"],
                cwd=codebase_path,
                capture_output=True,
                text=True,
                timeout=60,
            )

            if result.returncode == 0:
                import json

                data = json.loads(result.stdout)
                for vuln in data.get("vulns", []):
                    findings.append(
                        Finding(
                            check_name="dependency_vulnerability",
                            severity=Severity.HIGH,
                            file_path=str(codebase_path / "pyproject.toml"),
                            line_number=0,
                            code_snippet=f"{vuln.get('name', 'unknown')}",
                            description=f"Vulnerability found: {vuln.get('description', 'Unknown vulnerability')}",
                            remediation=f"Upgrade to fixed version: {vuln.get('fix_versions', ['latest'])[0]}",
                            references=[vuln.get("id", "")] if vuln.get("id") else [],
                        )
                    )
        except (subprocess.TimeoutExpired, FileNotFoundError, json.JSONDecodeError):
            # pip-audit not available or failed
            pass

        return findings
