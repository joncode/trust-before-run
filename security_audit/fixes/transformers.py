"""
AST-based code transformations.
"""

from __future__ import annotations

import ast
from pathlib import Path

from ..models import FixSuggestion


def apply_fix_to_file(file_path: Path, fix_suggestion: FixSuggestion) -> bool:
    """
    Apply a fix suggestion to a file.

    Args:
        file_path: Path to file to fix
        fix_suggestion: Fix suggestion to apply

    Returns:
        True if fix was applied, False otherwise
    """
    try:
        content = file_path.read_text(encoding="utf-8")
        lines = content.split("\n")

        # Find the line with the code to fix
        code_before = fix_suggestion.code_before.strip()
        for i, line in enumerate(lines):
            if code_before in line:
                # Replace the line
                lines[i] = line.replace(code_before, fix_suggestion.code_after.strip())
                file_path.write_text("\n".join(lines), encoding="utf-8")
                return True
    except Exception:
        pass

    return False


def validate_fix(file_path: Path, fix_suggestion: FixSuggestion) -> bool:
    """
    Validate that a fix can be safely applied.

    Args:
        file_path: Path to file
        fix_suggestion: Fix suggestion

    Returns:
        True if fix is safe to apply
    """
    # Basic validation: check if code parses correctly
    try:
        content = file_path.read_text(encoding="utf-8")
        modified_content = content.replace(fix_suggestion.code_before, fix_suggestion.code_after)
        ast.parse(modified_content)
        return True
    except SyntaxError:
        return False
