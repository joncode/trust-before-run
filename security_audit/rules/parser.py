"""
YAML rule parser.
"""

from __future__ import annotations

from pathlib import Path

try:
    import yaml

    HAS_YAML = True
except ImportError:
    HAS_YAML = False


class Rule:
    """A custom security rule."""

    def __init__(
        self,
        name: str,
        description: str,
        severity: str,
        pattern: str,
        file_pattern: str = "**/*.py",
        check_type: str = "regex",
    ):
        """Initialize rule."""
        self.name = name
        self.description = description
        self.severity = severity
        self.pattern = pattern
        self.file_pattern = file_pattern
        self.check_type = check_type


def parse_rules(rules_path: Path) -> list[Rule]:
    """
    Parse rules from YAML file.

    Args:
        rules_path: Path to rules YAML file

    Returns:
        List of Rule objects
    """
    if not HAS_YAML:
        raise ImportError(
            "PyYAML required for custom rules. Install with: pip install pyyaml"
        )

    if not rules_path.exists():
        return []

    with rules_path.open("r", encoding="utf-8") as f:
        data = yaml.safe_load(f)

    rules: list[Rule] = []
    for rule_data in data.get("rules", []):
        rule = Rule(
            name=rule_data.get("name", ""),
            description=rule_data.get("description", ""),
            severity=rule_data.get("severity", "MEDIUM"),
            pattern=rule_data.get("pattern", ""),
            file_pattern=rule_data.get("file_pattern", "**/*.py"),
            check_type=rule_data.get("check_type", "regex"),
        )
        rules.append(rule)

    return rules


def generate_rule_template(output_path: Path) -> None:
    """
    Generate a template YAML file for custom rules.

    Args:
        output_path: Path to write template file
    """
    template = """version: "1.0"
rules:
  - name: "no_dangerous_imports"
    description: "Block dangerous imports like eval, exec, compile"
    severity: "HIGH"
    pattern: "import.*(eval|exec|compile)"
    file_pattern: "**/*.py"
    check_type: "regex"
    
  - name: "require_type_hints"
    description: "Require type hints for security-critical functions"
    severity: "MEDIUM"
    pattern: "def.*credential|def.*auth|def.*token"
    file_pattern: "**/*.py"
    check_type: "regex"
    
  - name: "no_raw_sql"
    description: "Prevent raw SQL queries"
    severity: "CRITICAL"
    pattern: "execute.*['\"].*SELECT|INSERT|UPDATE|DELETE"
    file_pattern: "**/*.py"
    check_type: "regex"
"""

    output_path.write_text(template, encoding="utf-8")
