"""
File-related utilities for security audit framework.
"""

from __future__ import annotations

from pathlib import Path

DEFAULT_EXCLUDES = [
    ".git/**",
    ".venv/**",
    "venv/**",
    "node_modules/**",
    "__pycache__/**",
    ".pytest_cache/**",
    ".mypy_cache/**",
    ".ruff_cache/**",
    ".tox/**",
    "dist/**",
    "build/**",
    # Non-production directories
    "**/tests/**",
    "**/test/**",
    "**/demos/**",
    "**/examples/**",
    "**/docs/**",
]


def _walk_files(root: Path, exclude_patterns: list[str]) -> list[Path]:
    """
    Walk directory tree and collect files, excluding those matching patterns.

    Args:
        root: Root directory to walk
        exclude_patterns: List of glob patterns to exclude

    Returns:
        List of file paths that should be scanned
    """
    files = []

    for path in root.rglob("*"):
        if path.is_dir():
            continue

        rel = path.relative_to(root)

        if any(rel.match(pat) for pat in exclude_patterns):
            continue

        files.append(path)

    return files


def collect_files(
    root: Path,
    excludes: list[str] | None = None,
    use_default_excludes: bool = True,
) -> list[Path]:
    """
    Collect files from a directory tree, merging default and user excludes.

    Args:
        root: Root directory to collect files from
        excludes: Optional list of additional exclude patterns
        use_default_excludes: Whether to include DEFAULT_EXCLUDES

    Returns:
        List of file paths that should be scanned
    """
    exclude_patterns = []

    if use_default_excludes:
        exclude_patterns.extend(DEFAULT_EXCLUDES)

    if excludes:
        exclude_patterns.extend(excludes)

    return _walk_files(root, exclude_patterns)
