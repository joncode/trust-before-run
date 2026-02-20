"""
PCI-DSS compliance mappings.
"""

from __future__ import annotations

from .standards import ComplianceStandard, StandardCategory


class PCIDSSStandard(ComplianceStandard):
    """PCI-DSS v4.0 compliance standard."""

    def get_categories(self) -> list[StandardCategory]:
        """Get PCI-DSS requirement categories."""
        from .standards import StandardCategory

        return [
            StandardCategory(
                id="Req 3.4",
                name="Render PAN unreadable anywhere it is stored",
                description="Protect stored cardholder data",
                patterns=[{"check": "credential_security", "pattern": "plaintext_storage"}],
            ),
            StandardCategory(
                id="Req 4.1",
                name="Use strong cryptography",
                description="Encrypt transmission of cardholder data",
                patterns=[{"check": "network_security", "pattern": "ssl_verification"}],
            ),
            StandardCategory(
                id="Req 6.5",
                name="Address common coding vulnerabilities",
                description="Develop and maintain secure systems",
                patterns=[
                    {"check": "command_execution_security", "pattern": "shell_injection"},
                    {"check": "filesystem_security", "pattern": "path_traversal"},
                ],
            ),
        ]

    def map_finding(self, check_name: str, description: str) -> list[str]:
        """Map finding to PCI-DSS requirements."""
        categories: list[str] = []

        if "credential" in check_name or "plaintext" in description.lower():
            categories.append("Req 3.4")
        if "ssl" in description.lower() or "encrypt" in description.lower():
            categories.append("Req 4.1")
        if "injection" in description.lower() or "traversal" in description.lower():
            categories.append("Req 6.5")

        return categories
