"""
Pattern matching for custom rules.
"""

from __future__ import annotations

import ast
import re
from pathlib import Path


def match_pattern(content: str, pattern: str, check_type: str) -> list[tuple[int, str]]:
    """
    Match a pattern against file content.

    Args:
        content: File content to search
        pattern: Pattern to match
        check_type: Type of check ("regex", "ast", "semantic")

    Returns:
        List of (line_number, matched_text) tuples
    """
    matches: list[tuple[int, str]] = []

    if check_type == "regex":
        lines = content.split("\n")
        for line_num, line in enumerate(lines, 1):
            if re.search(pattern, line, re.IGNORECASE):
                matches.append((line_num, line.strip()))
    elif check_type == "ast":
        try:
            tree = ast.parse(content)
            for node in ast.walk(tree):
                if _ast_matches(node, pattern):
                    matches.append((node.lineno, ast.unparse(node) if hasattr(ast, "unparse") else str(node)))
        except SyntaxError:
            pass

    return matches


def _ast_matches(node: ast.AST, pattern: str) -> bool:
    """Check if AST node matches pattern."""
    # Simple AST matching - can be extended
    node_str = str(node)
    return pattern.lower() in node_str.lower()
