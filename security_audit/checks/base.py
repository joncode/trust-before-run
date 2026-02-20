"""
Base class for security checks.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from pathlib import Path
from typing import TYPE_CHECKING

from ..models import Finding, Severity

if TYPE_CHECKING:
    from ..config import AuditConfig


class SecurityCheck(ABC):
    """Base class for all security checks."""

    def __init__(self, config: AuditConfig):
        """Initialize check with configuration."""
        self.config = config

    @abstractmethod
    def check(self, codebase_path: Path) -> list[Finding]:
        """
        Run the security check.

        Args:
            codebase_path: Path to the codebase root

        Returns:
            List of findings
        """
        pass

    @abstractmethod
    def name(self) -> str:
        """Return the name of this check."""
        pass

    @abstractmethod
    def description(self) -> str:
        """Return a description of what this check does."""
        pass

    def _should_scan_file(self, file_path: Path) -> bool:
        """Check if file should be scanned."""
        return self.config.should_scan_file(file_path)

    def _read_file_safely(self, file_path: Path) -> str | None:
        """Safely read a file, returning None on error."""
        try:
            if file_path.is_file() and file_path.exists():
                return file_path.read_text(encoding="utf-8", errors="ignore")
        except Exception:
            pass
        return None

    def _detect_file_context(self, file_path: Path) -> str:
        """
        Detect the context of a file (test, documentation, example, production).
        
        Args:
            file_path: Path to the file
            
        Returns:
            Context string: "test", "documentation", "example", or "production"
        """
        file_str = str(file_path)
        file_name = file_path.name.lower()
        parent_dirs = [p.lower() for p in file_path.parts]
        
        # Check for test files
        if (
            "test" in file_name
            or file_name.startswith("test_")
            or file_name.endswith("_test.py")
            or "tests" in parent_dirs
            or "test" in parent_dirs
        ):
            return "test"
        
        # Check for example/demo files
        if (
            "example" in file_name
            or "demo" in file_name
            or "examples" in parent_dirs
            or "demos" in parent_dirs
            or "sample" in file_name
        ):
            return "example"
        
        # Check for documentation
        if (
            file_name.endswith(".md")
            or "docs" in parent_dirs
            or "documentation" in parent_dirs
        ):
            return "documentation"
        
        return "production"

    def _is_in_comment_or_docstring(self, line: str, line_num: int, all_lines: list[str]) -> bool:
        """
        Check if a line is in a comment or docstring.
        
        Args:
            line: The line to check
            line_num: Line number (1-indexed)
            all_lines: All lines in the file
            
        Returns:
            True if line is in comment/docstring
        """
        stripped = line.strip()
        
        # Check for comment
        if stripped.startswith("#"):
            return True
        
        # Check for docstring (simple heuristic: triple quotes nearby)
        # Look backwards for opening docstring
        for i in range(max(0, line_num - 10), line_num):
            if '"""' in all_lines[i] or "'''" in all_lines[i]:
                # Check if it's closed before our line
                content_between = "\n".join(all_lines[i:line_num])
                quote_count = content_between.count('"""') + content_between.count("'''")
                if quote_count % 2 == 1:  # Odd count means we're inside a docstring
                    return True
        
        return False
