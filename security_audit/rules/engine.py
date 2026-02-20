"""
Custom rule engine.
"""

from __future__ import annotations

from pathlib import Path

from ..config import AuditConfig
from ..models import Finding, Severity
from .parser import Rule, parse_rules
from .patterns import match_pattern
from .validators import validate_rule


class RuleEngine:
    """Engine for executing custom security rules."""

    def __init__(self, config: AuditConfig):
        """
        Initialize rule engine.

        Args:
            config: Audit configuration
        """
        self.config = config
        self.rules: list[Rule] = []

        if config.custom_rules_path:
            self.rules = parse_rules(config.custom_rules_path)

    def check(self, codebase_path: Path) -> list[Finding]:
        """
        Run custom rules against codebase.

        Args:
            codebase_path: Path to codebase root

        Returns:
            List of findings from custom rules
        """
        findings: list[Finding] = []

        for rule in self.rules:
            # Validate rule
            errors = validate_rule(rule)
            if errors:
                continue

            # Find matching files
            for file_path in codebase_path.rglob(rule.file_pattern):
                if not self.config.should_scan_file(file_path):
                    continue

                content = self._read_file_safely(file_path)
                if not content:
                    continue

                # Match pattern
                matches = match_pattern(content, rule.pattern, rule.check_type)
                for line_num, matched_text in matches:
                    findings.append(
                        Finding(
                            check_name=f"custom_rule:{rule.name}",
                            severity=Severity[rule.severity.upper()],
                            file_path=str(file_path),
                            line_number=line_num,
                            code_snippet=matched_text[:200],
                            description=f"Custom rule violation: {rule.description}",
                            remediation=f"Fix violation of rule '{rule.name}': {rule.description}",
                            references=[],
                        )
                    )

        return findings

    def _read_file_safely(self, file_path: Path) -> str | None:
        """Safely read a file."""
        try:
            if file_path.is_file() and file_path.exists():
                return file_path.read_text(encoding="utf-8", errors="ignore")
        except Exception:
            pass
        return None
