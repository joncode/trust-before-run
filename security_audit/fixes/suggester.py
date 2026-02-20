"""
Fix suggestion engine.
"""

from __future__ import annotations

import re

from ..config import AuditConfig
from ..models import Finding, FixSuggestion


class FixSuggester:
    """Generates fix suggestions for findings."""

    def __init__(self, config: AuditConfig):
        """
        Initialize fix suggester.

        Args:
            config: Audit configuration
        """
        self.config = config

    def suggest_fixes(self, findings: list[Finding]) -> list[Finding]:
        """
        Add fix suggestions to findings.

        Args:
            findings: List of findings

        Returns:
            Findings with fix suggestions added
        """
        for finding in findings:
            if finding.fix_suggestion is None:
                suggestion = self._suggest_fix(finding)
                if suggestion:
                    finding.fix_suggestion = suggestion

        return findings

    def _suggest_fix(self, finding: Finding) -> FixSuggestion | None:
        """Generate fix suggestion for a finding."""
        # Shell injection fixes
        if "shell=True" in finding.code_snippet or "shell injection" in finding.description.lower():
            return self._fix_shell_injection(finding)

        # Missing timeout fixes
        if "timeout" in finding.description.lower() and "missing" in finding.description.lower():
            return self._fix_missing_timeout(finding)

        # SSL verification fixes
        if "ssl" in finding.description.lower() or "verify=False" in finding.code_snippet:
            return self._fix_ssl_verification(finding)

        # Path traversal fixes
        if "path traversal" in finding.description.lower():
            return self._fix_path_traversal(finding)

        return None

    def _fix_shell_injection(self, finding: Finding) -> FixSuggestion:
        """Suggest fix for shell injection."""
        code_before = finding.code_snippet
        code_after = code_before.replace("shell=True", "shell=False")

        # Try to convert command string to list
        if "subprocess.run" in code_before and '"' in code_before:
            # Simple heuristic: if command is a string, suggest using shlex.split
            code_after = code_before.replace(
                'subprocess.run(',
                'import shlex\nsubprocess.run(shlex.split(',
            )

        return FixSuggestion(
            description="Replace shell=True with shell=False and use command list",
            code_before=code_before,
            code_after=code_after,
            confidence=0.8,
            safety_level="safe",
            requires_manual_review=True,
        )

    def _fix_missing_timeout(self, finding: Finding) -> FixSuggestion:
        """Suggest fix for missing timeout."""
        code_before = finding.code_snippet

        # Add timeout parameter
        if ")" in code_before:
            code_after = code_before.rstrip(")") + ", timeout=30.0)"
        else:
            code_after = code_before

        return FixSuggestion(
            description="Add timeout parameter to prevent hanging requests",
            code_before=code_before,
            code_after=code_after,
            confidence=0.9,
            safety_level="safe",
            requires_manual_review=False,
        )

    def _fix_ssl_verification(self, finding: Finding) -> FixSuggestion:
        """Suggest fix for SSL verification."""
        code_before = finding.code_snippet
        code_after = code_before.replace("verify=False", "verify=True")

        return FixSuggestion(
            description="Enable SSL verification to prevent MITM attacks",
            code_before=code_before,
            code_after=code_after,
            confidence=0.95,
            safety_level="safe",
            requires_manual_review=False,
        )

    def _fix_path_traversal(self, finding: Finding) -> FixSuggestion:
        """Suggest fix for path traversal."""
        code_before = finding.code_snippet

        # Suggest adding path validation
        code_after = f"""# Add path validation
import os
from pathlib import Path

# Validate path stays within allowed directory
allowed_dir = Path("/allowed/path")
file_path = Path({code_before})
if not str(file_path.resolve()).startswith(str(allowed_dir.resolve())):
    raise ValueError("Path traversal detected")
"""

        return FixSuggestion(
            description="Add path validation using os.path.commonpath()",
            code_before=code_before,
            code_after=code_after,
            confidence=0.7,
            safety_level="review",
            requires_manual_review=True,
        )
