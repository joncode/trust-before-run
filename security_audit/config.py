"""
Configuration for security audit framework.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .utils.files import DEFAULT_EXCLUDES


@dataclass
class AuditConfig:
    """Configuration for security audit."""

    # User-provided paths to exclude from scanning
    exclude_paths: list[str] = field(default_factory=list)
    
    # Whether to include default excludes
    use_default_excludes: bool = True

    # Whitelisted domains (known safe)
    whitelisted_domains: list[str] = field(
        default_factory=lambda: [
            # API endpoints
            "api.github.com",
            "api.hubapi.com",
            "api.search.brave.com",
            "api.resend.com",
            "api.anthropic.com",
            "api.adenhq.com",
            "integration.adenhq.com",
            "www.googleapis.com",
            # Documentation domains
            "owasp.org",
            "docs.python.org",
            "docs.python-requests.org",
            "docs.github.com",
            "github.com",
            "docs.litellm.ai",
            "www.w3.org",
            # Service provider domains
            "platform.openai.com",
            "console.anthropic.com",
            "resend.com",
            "brave.com",
            "console.cloud.google.com",
            "programmablesearchengine.google.com",
            "developers.hubspot.com",
            "app.hubspot.com",
            # Example/test domains
            "example.com",
        ]
    )

    # Enable/disable specific check categories
    enable_network_checks: bool = True
    enable_filesystem_checks: bool = True
    enable_command_execution_checks: bool = True
    enable_credential_checks: bool = True
    enable_privacy_checks: bool = True
    enable_dependency_checks: bool = True

    # Severity threshold (only report findings at or above this level)
    min_severity: str = "INFO"

    # Risk Scoring
    risk_score_weights: dict[str, float] = field(
        default_factory=lambda: {
            "critical": 10.0,
            "high": 5.0,
            "medium": 2.0,
            "low": 1.0,
            "info": 0.5,
        }
    )

    # Baseline
    baseline_dir: Path | None = None
    baseline_retention_days: int = 90

    # Dependencies
    enable_dependency_scanning: bool = True
    dependency_scanner: str = "both"  # "pip-audit", "safety", "both"

    # Custom Rules
    custom_rules_path: Path | None = None

    # Compliance
    compliance_standards: list[str] = field(default_factory=list)

    # Fixes
    enable_fix_suggestions: bool = True
    auto_fix_enabled: bool = False
    fix_backup_enabled: bool = True

    # Context filtering
    exclude_test_files: bool = False  # If True, completely exclude test files from findings

    # Additional metadata
    metadata: dict[str, Any] = field(default_factory=dict)

    def _get_exclude_patterns(self) -> list[str]:
        """Get merged exclude patterns (defaults + user excludes)."""
        exclude_patterns = []
        
        if self.use_default_excludes:
            exclude_patterns.extend(DEFAULT_EXCLUDES)
        
        if self.exclude_paths:
            exclude_patterns.extend(self.exclude_paths)
        
        return exclude_patterns

    def should_scan_file(self, file_path: Path) -> bool:
        """Check if a file should be scanned."""
        file_str = str(file_path)
        for pattern in self._get_exclude_patterns():
            if Path(file_str).match(pattern) or pattern in file_str:
                return False
        return True
