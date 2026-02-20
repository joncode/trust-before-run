"""
Safe fix application.
"""

from __future__ import annotations

import shutil
from datetime import datetime
from pathlib import Path

from ..config import AuditConfig
from ..models import Finding, FixSuggestion


class FixApplier:
    """Safely applies fixes to codebase."""

    def __init__(self, config: AuditConfig):
        """
        Initialize fix applier.

        Args:
            config: Audit configuration
        """
        self.config = config

    def apply_fixes(self, findings: list[Finding], codebase_path: Path) -> int:
        """
        Apply safe fixes to codebase.

        Args:
            findings: List of findings with fix suggestions
            codebase_path: Path to codebase root

        Returns:
            Number of fixes applied
        """
        applied_count = 0

        for finding in findings:
            if not finding.fix_suggestion:
                continue

            # Only apply safe fixes automatically
            if finding.fix_suggestion.safety_level != "safe":
                continue

            if finding.fix_suggestion.requires_manual_review and not self.config.auto_fix_enabled:
                continue

            file_path = codebase_path / finding.file_path
            if not file_path.exists():
                continue

            # Create backup if enabled
            if self.config.fix_backup_enabled:
                self._create_backup(file_path)

            # Apply fix
            from .transformers import apply_fix_to_file, validate_fix

            if validate_fix(file_path, finding.fix_suggestion):
                if apply_fix_to_file(file_path, finding.fix_suggestion):
                    applied_count += 1

        return applied_count

    def _create_backup(self, file_path: Path) -> None:
        """Create backup of file before modification."""
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        backup_path = file_path.with_suffix(f"{file_path.suffix}.backup_{timestamp}")
        shutil.copy2(file_path, backup_path)
