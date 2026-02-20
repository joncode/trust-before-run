"""
Tests for compliance mapping.
"""

from __future__ import annotations

import pytest

from security_audit.compliance.mapper import ComplianceMapper
from security_audit.compliance.owasp import OWASPTop10Standard
from security_audit.config import AuditConfig
from security_audit.models import AuditReport, Finding, Severity


def test_owasp_mapping() -> None:
    """Test OWASP Top 10 mapping."""
    standard = OWASPTop10Standard()
    categories = standard.get_categories()
    assert len(categories) > 0
    assert any(cat.id == "A01:2021" for cat in categories)

    # Test finding mapping
    categories = standard.map_finding("filesystem_security", "Path traversal vulnerability detected")
    assert "A01:2021" in categories


def test_compliance_mapper() -> None:
    """Test compliance mapper."""
    config = AuditConfig()
    config.compliance_standards = ["owasp-top10"]

    findings = [
        Finding(
            check_name="filesystem_security",
            severity=Severity.HIGH,
            file_path="test.py",
            line_number=1,
            code_snippet="open('../file')",
            description="Path traversal vulnerability detected",
            remediation="Fix it",
        )
    ]

    report = AuditReport(
        codebase_path="/test",
        findings=findings,
    )

    mapper = ComplianceMapper(config)
    mapped_report = mapper.map_findings(report)

    assert len(mapped_report.compliance_mappings) > 0
    assert any(f.compliance_mappings for f in mapped_report.findings)
