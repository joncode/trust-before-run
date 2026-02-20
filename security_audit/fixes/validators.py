"""
Fix validation.
"""

from __future__ import annotations

import ast
from pathlib import Path

from ..models import FixSuggestion


def validate_fix_safety(fix_suggestion: FixSuggestion, file_path: Path) -> bool:
    """
    Validate that a fix is safe to apply.

    Args:
        fix_suggestion: Fix suggestion to validate
        file_path: Path to file

    Returns:
        True if fix is safe
    """
    try:
        content = file_path.read_text(encoding="utf-8")
        modified_content = content.replace(fix_suggestion.code_before, fix_suggestion.code_after)

        # Check if modified code parses correctly
        ast.parse(modified_content)

        # Additional safety checks
        if fix_suggestion.safety_level == "risky":
            return False

        return True
    except (SyntaxError, FileNotFoundError):
        return False
