"""
OWASP Top 10 2021 compliance mappings.
"""

from __future__ import annotations

from .standards import ComplianceStandard, StandardCategory


class OWASPTop10Standard(ComplianceStandard):
    """OWASP Top 10 2021 standard."""

    def get_categories(self) -> list[StandardCategory]:
        """Get OWASP Top 10 categories."""
        from .standards import StandardCategory

        return [
            StandardCategory(
                id="A01:2021",
                name="Broken Access Control",
                description="Access control enforces policy such that users cannot act outside of their intended permissions.",
                patterns=[
                    {"check": "filesystem_security", "pattern": "path_traversal"},
                    {"check": "command_execution_security", "pattern": "shell_injection"},
                ],
            ),
            StandardCategory(
                id="A02:2021",
                name="Cryptographic Failures",
                description="Failures related to cryptography which often lead to exposure of sensitive data.",
                patterns=[
                    {"check": "credential_security", "pattern": "hardcoded_secret"},
                    {"check": "credential_security", "pattern": "plaintext_storage"},
                ],
            ),
            StandardCategory(
                id="A03:2021",
                name="Injection",
                description="Injection flaws occur when untrusted data is sent to an interpreter as part of a command or query.",
                patterns=[
                    {"check": "command_execution_security", "pattern": "shell_injection"},
                    {"check": "network_security", "pattern": "sql_injection"},
                ],
            ),
            StandardCategory(
                id="A05:2021",
                name="Security Misconfiguration",
                description="Security misconfiguration is the most commonly seen issue.",
                patterns=[
                    {"check": "network_security", "pattern": "ssl_verification"},
                    {"check": "filesystem_security", "pattern": "file_permissions"},
                ],
            ),
            StandardCategory(
                id="A09:2021",
                name="Security Logging and Monitoring Failures",
                description="Insufficient logging and monitoring.",
                patterns=[
                    {"check": "privacy_security", "pattern": "pii_logging"},
                ],
            ),
        ]

    def map_finding(self, check_name: str, description: str) -> list[str]:
        """Map finding to OWASP categories."""
        categories: list[str] = []

        # Map based on check name and description
        if "path_traversal" in description.lower() or "filesystem" in check_name:
            categories.append("A01:2021")
        if "shell" in description.lower() or "command" in check_name:
            categories.append("A01:2021")
            categories.append("A03:2021")
        if "credential" in check_name or "secret" in description.lower():
            categories.append("A02:2021")
        if "ssl" in description.lower() or "verify" in description.lower():
            categories.append("A05:2021")
        if "logging" in check_name or "pii" in description.lower():
            categories.append("A09:2021")

        return categories
