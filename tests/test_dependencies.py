"""
Tests for dependency vulnerability scanning.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from security_audit.config import AuditConfig
from security_audit.dependencies.scanner import DependencyScanner


def test_dependency_scanner_initialization() -> None:
    """Test dependency scanner initialization."""
    config = AuditConfig()
    scanner = DependencyScanner(config)
    assert scanner is not None


def test_dependency_scanner_graceful_fallback(tmp_path: Path) -> None:
    """Test that dependency scanner handles missing tools gracefully."""
    config = AuditConfig()
    config.enable_dependency_scanning = True
    config.dependency_scanner = "both"

    scanner = DependencyScanner(config)
    findings = scanner.scan(tmp_path)

    # Should return empty list or findings, not raise exception
    assert isinstance(findings, list)
