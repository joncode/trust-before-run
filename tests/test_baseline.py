"""
Tests for baseline management.
"""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

import pytest

from security_audit.baseline.manager import BaselineManager
from security_audit.baseline.storage import load_baseline, save_baseline
from security_audit.config import AuditConfig
from security_audit.models import AuditReport, Baseline, Finding, Severity


def test_save_and_load_baseline(tmp_path: Path) -> None:
    """Test saving and loading baseline."""
    baseline_path = tmp_path / "baseline.json"

    findings = [
        Finding(
            check_name="test",
            severity=Severity.HIGH,
            file_path="test.py",
            line_number=1,
            code_snippet="test",
            description="Test finding",
            remediation="Fix it",
        )
    ]

    baseline = Baseline(
        codebase_path="/test",
        timestamp=datetime.now(UTC),
        findings=findings,
        risk_score=5.0,
        summary={"total": 1, "high": 1, "critical": 0, "medium": 0, "low": 0, "info": 0},
    )

    save_baseline(baseline, baseline_path)
    assert baseline_path.exists()

    loaded = load_baseline(baseline_path)
    assert loaded is not None
    assert loaded.codebase_path == baseline.codebase_path
    assert len(loaded.findings) == 1
    assert loaded.risk_score == 5.0


def test_baseline_comparison(tmp_path: Path) -> None:
    """Test baseline comparison."""
    config = AuditConfig()
    manager = BaselineManager(config)

    # Create baseline
    baseline_path = tmp_path / "baseline.json"
    baseline_findings = [
        Finding(
            check_name="test1",
            severity=Severity.HIGH,
            file_path="test1.py",
            line_number=1,
            code_snippet="test",
            description="Finding 1",
            remediation="Fix it",
        )
    ]

    baseline = Baseline(
        codebase_path="/test",
        timestamp=datetime.now(UTC),
        findings=baseline_findings,
        risk_score=5.0,
        summary={"total": 1, "high": 1, "critical": 0, "medium": 0, "low": 0, "info": 0},
    )

    save_baseline(baseline, baseline_path)

    # Create current report with new finding
    current_findings = [
        Finding(
            check_name="test2",
            severity=Severity.HIGH,
            file_path="test2.py",
            line_number=1,
            code_snippet="test",
            description="Finding 2",
            remediation="Fix it",
        )
    ]

    current_report = AuditReport(
        codebase_path="/test",
        findings=current_findings,
        risk_score=5.0,
    )

    comparison = manager.compare(current_report, baseline_path)
    assert comparison is not None
    assert comparison["new_count"] == 1
    assert comparison["fixed_count"] == 1
    assert comparison["unchanged_count"] == 0
