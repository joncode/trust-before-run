"""
Tests for custom rules engine.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from security_audit.config import AuditConfig
from security_audit.rules.engine import RuleEngine
from security_audit.rules.parser import Rule, generate_rule_template, parse_rules
from security_audit.rules.validators import validate_rule


def test_rule_validation() -> None:
    """Test rule validation."""
    valid_rule = Rule(
        name="test_rule",
        description="Test rule",
        severity="HIGH",
        pattern="test.*pattern",
        file_pattern="**/*.py",
        check_type="regex",
    )

    errors = validate_rule(valid_rule)
    assert len(errors) == 0

    invalid_rule = Rule(
        name="",
        description="",
        severity="INVALID",
        pattern="",
        file_pattern="**/*.py",
        check_type="invalid",
    )

    errors = validate_rule(invalid_rule)
    assert len(errors) > 0


def test_generate_rule_template(tmp_path: Path) -> None:
    """Test rule template generation."""
    template_path = tmp_path / "template.yaml"
    generate_rule_template(template_path)
    assert template_path.exists()

    content = template_path.read_text()
    assert "version" in content
    assert "rules" in content


def test_rule_engine(tmp_path: Path) -> None:
    """Test rule engine execution."""
    # Create a test rule file
    rule_file = tmp_path / "rules.yaml"
    rule_file.write_text(
        """version: "1.0"
rules:
  - name: "no_eval"
    description: "Block eval usage"
    severity: "HIGH"
    pattern: 'eval\\('
    file_pattern: "**/*.py"
    check_type: "regex"
"""
    )

    # Create test codebase
    codebase = tmp_path / "codebase"
    codebase.mkdir()
    test_file = codebase / "test.py"
    test_file.write_text("result = eval('1+1')\n")

    config = AuditConfig()
    config.custom_rules_path = rule_file

    engine = RuleEngine(config)
    findings = engine.check(codebase)

    assert len(findings) > 0
    assert any("no_eval" in f.check_name for f in findings)
