"""
Tests for main security auditor.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from security_audit.auditor import SecurityAuditor
from security_audit.config import AuditConfig


def test_auditor_initialization(tmp_path: Path) -> None:
    """Test auditor initialization."""
    config = AuditConfig()
    auditor = SecurityAuditor(tmp_path, config)
    assert auditor.codebase_path == tmp_path
    assert len(auditor.checks) > 0


def test_auditor_run_checks(tmp_path: Path) -> None:
    """Test running security checks."""
    # Create a test file with a vulnerability
    test_file = tmp_path / "test.py"
    test_file.write_text("subprocess.run('ls', shell=True)\n")

    config = AuditConfig()
    auditor = SecurityAuditor(tmp_path, config)
    report = auditor.run_checks()

    assert report is not None
    assert report.codebase_path == str(tmp_path)
    assert isinstance(report.findings, list)


def test_auditor_generate_report(tmp_path: Path) -> None:
    """Test report generation."""
    config = AuditConfig()
    auditor = SecurityAuditor(tmp_path, config)

    # Test markdown report
    markdown_report = auditor.generate_report("markdown")
    assert "# Security Audit Report" in markdown_report

    # Test JSON report
    json_report = auditor.generate_report("json")
    assert "codebase_path" in json_report

    # Test HTML report
    html_report = auditor.generate_report("html")
    assert "<html>" in html_report
