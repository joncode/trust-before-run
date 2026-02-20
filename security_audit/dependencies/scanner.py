"""
Dependency scanner interface and coordinator.
"""

from __future__ import annotations

from pathlib import Path

from ..config import AuditConfig
from ..models import Finding, Severity
from .pip_audit import PipAuditScanner
from .safety import SafetyScanner


class DependencyScanner:
    """Coordinates dependency vulnerability scanning."""

    def __init__(self, config: AuditConfig):
        """
        Initialize dependency scanner.

        Args:
            config: Audit configuration
        """
        self.config = config
        self.pip_audit_scanner = PipAuditScanner(config)
        self.safety_scanner = SafetyScanner(config)

    def scan(self, codebase_path: Path) -> list[Finding]:
        """
        Scan dependencies for vulnerabilities.

        Args:
            codebase_path: Path to codebase root

        Returns:
            List of vulnerability findings
        """
        findings: list[Finding] = []

        if self.config.dependency_scanner in ["pip-audit", "both"]:
            try:
                findings.extend(self.pip_audit_scanner.scan(codebase_path))
            except Exception:
                # Graceful fallback if pip-audit fails
                pass

        if self.config.dependency_scanner in ["safety", "both"] and not findings:
            try:
                findings.extend(self.safety_scanner.scan(codebase_path))
            except Exception:
                # Graceful fallback if safety fails
                pass

        return findings
