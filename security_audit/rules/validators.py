"""
Rule validation.
"""

from __future__ import annotations

from ..models import Severity
from .parser import Rule


def validate_rule(rule: Rule) -> list[str]:
    """
    Validate a rule definition.

    Args:
        rule: Rule to validate

    Returns:
        List of validation errors (empty if valid)
    """
    errors: list[str] = []

    if not rule.name:
        errors.append("Rule name is required")
    if not rule.description:
        errors.append("Rule description is required")
    if rule.severity.upper() not in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]:
        errors.append(f"Invalid severity: {rule.severity}")
    if not rule.pattern:
        errors.append("Rule pattern is required")
    if rule.check_type not in ["regex", "ast", "semantic"]:
        errors.append(f"Invalid check_type: {rule.check_type}")

    return errors
