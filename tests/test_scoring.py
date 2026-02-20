"""
Tests for risk scoring and prioritization.
"""

from __future__ import annotations

import pytest

from security_audit.config import AuditConfig
from security_audit.models import Finding, Severity
from security_audit.scoring.calculator import calculate_finding_risk_score, calculate_risk_score
from security_audit.scoring.prioritizer import generate_action_plan, prioritize_findings


def test_calculate_risk_score() -> None:
    """Test risk score calculation."""
    config = AuditConfig()
    findings = [
        Finding(
            check_name="test",
            severity=Severity.CRITICAL,
            file_path="test.py",
            line_number=1,
            code_snippet="test",
            description="Critical issue",
            remediation="Fix it",
        ),
        Finding(
            check_name="test",
            severity=Severity.HIGH,
            file_path="test.py",
            line_number=2,
            code_snippet="test",
            description="High issue",
            remediation="Fix it",
        ),
    ]

    score = calculate_risk_score(findings, config)
    assert score > 0
    assert score == 15.0  # 10 (critical) + 5 (high)


def test_calculate_finding_risk_score() -> None:
    """Test individual finding risk score calculation."""
    config = AuditConfig()
    finding = Finding(
        check_name="test",
        severity=Severity.MEDIUM,
        file_path="test.py",
        line_number=1,
        code_snippet="test",
        description="Medium issue",
        remediation="Fix it",
        metadata={"exploitability": 1.5, "impact": 2.0},
    )

    score = calculate_finding_risk_score(finding, config)
    assert score > 0
    # Base score (2.0) * exploitability (1.5) * impact (2.0) = 6.0
    assert score == 6.0


def test_prioritize_findings() -> None:
    """Test finding prioritization."""
    findings = [
        Finding(
            check_name="test1",
            severity=Severity.LOW,
            file_path="test.py",
            line_number=1,
            code_snippet="test",
            description="Low issue",
            remediation="Fix it",
        ),
        Finding(
            check_name="test2",
            severity=Severity.CRITICAL,
            file_path="test.py",
            line_number=2,
            code_snippet="test",
            description="Critical issue",
            remediation="Fix it",
        ),
        Finding(
            check_name="test3",
            severity=Severity.HIGH,
            file_path="test.py",
            line_number=3,
            code_snippet="test",
            description="High issue",
            remediation="Fix it",
        ),
    ]

    prioritized = prioritize_findings(findings)
    assert prioritized[0].severity == Severity.CRITICAL
    assert prioritized[1].severity == Severity.HIGH
    assert prioritized[2].severity == Severity.LOW


def test_generate_action_plan() -> None:
    """Test action plan generation."""
    findings = [
        Finding(
            check_name=f"test{i}",
            severity=Severity.HIGH,
            file_path="test.py",
            line_number=i,
            code_snippet="test",
            description="High issue",
            remediation="Fix it",
        )
        for i in range(15)
    ]

    action_plan = generate_action_plan(findings, limit=10)
    assert len(action_plan) == 10
    assert all(f.severity == Severity.HIGH for f in action_plan)
