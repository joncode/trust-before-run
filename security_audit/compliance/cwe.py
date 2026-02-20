"""
CWE Top 25 compliance mappings.
"""

from __future__ import annotations

from .standards import ComplianceStandard, StandardCategory


class CWETop25Standard(ComplianceStandard):
    """CWE Top 25 Most Dangerous Software Weaknesses."""

    def get_categories(self) -> list[StandardCategory]:
        """Get CWE Top 25 categories."""
        from .standards import StandardCategory

        return [
            StandardCategory(
                id="CWE-79",
                name="Improper Neutralization of Input During Web Page Generation",
                description="Cross-site Scripting (XSS)",
                patterns=[{"check": "network_security", "pattern": "xss"}],
            ),
            StandardCategory(
                id="CWE-89",
                name="Improper Neutralization of Special Elements used in an SQL Command",
                description="SQL Injection",
                patterns=[{"check": "network_security", "pattern": "sql_injection"}],
            ),
            StandardCategory(
                id="CWE-22",
                name="Improper Limitation of a Pathname to a Restricted Directory",
                description="Path Traversal",
                patterns=[{"check": "filesystem_security", "pattern": "path_traversal"}],
            ),
            StandardCategory(
                id="CWE-78",
                name="Improper Neutralization of Special Elements used in an OS Command",
                description="OS Command Injection",
                patterns=[{"check": "command_execution_security", "pattern": "shell_injection"}],
            ),
            StandardCategory(
                id="CWE-798",
                name="Use of Hard-coded Credentials",
                description="Hard-coded credentials",
                patterns=[{"check": "credential_security", "pattern": "hardcoded_secret"}],
            ),
        ]

    def map_finding(self, check_name: str, description: str) -> list[str]:
        """Map finding to CWE categories."""
        categories: list[str] = []

        if "path" in description.lower() and "traversal" in description.lower():
            categories.append("CWE-22")
        if "shell" in description.lower() or ("command" in description.lower() and "injection" in description.lower()):
            categories.append("CWE-78")
        if "credential" in check_name or "secret" in description.lower() or "hardcoded" in description.lower():
            categories.append("CWE-798")
        if "sql" in description.lower() and "injection" in description.lower():
            categories.append("CWE-89")

        return categories
