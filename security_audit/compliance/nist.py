"""
NIST Cybersecurity Framework compliance mappings.
"""

from __future__ import annotations

from .standards import ComplianceStandard, StandardCategory


class NISTCSFStandard(ComplianceStandard):
    """NIST Cybersecurity Framework compliance."""

    def get_categories(self) -> list[StandardCategory]:
        """Get NIST CSF categories."""
        from .standards import StandardCategory

        return [
            StandardCategory(
                id="PR.AC-1",
                name="Identities and credentials are issued, managed, verified, revoked, and audited",
                description="Identity and access management",
                patterns=[{"check": "credential_security", "pattern": "hardcoded_secret"}],
            ),
            StandardCategory(
                id="PR.DS-1",
                name="Data-at-rest is protected",
                description="Data security",
                patterns=[{"check": "credential_security", "pattern": "plaintext_storage"}],
            ),
            StandardCategory(
                id="PR.DS-2",
                name="Data-in-transit is protected",
                description="Data security",
                patterns=[{"check": "network_security", "pattern": "ssl_verification"}],
            ),
            StandardCategory(
                id="PR.IP-1",
                name="A baseline configuration is established and maintained",
                description="Information protection processes",
                patterns=[{"check": "filesystem_security", "pattern": "file_permissions"}],
            ),
        ]

    def map_finding(self, check_name: str, description: str) -> list[str]:
        """Map finding to NIST CSF categories."""
        categories: list[str] = []

        if "credential" in check_name:
            categories.append("PR.AC-1")
        if "plaintext" in description.lower() or "storage" in description.lower():
            categories.append("PR.DS-1")
        if "ssl" in description.lower() or "transport" in description.lower():
            categories.append("PR.DS-2")
        if "permission" in description.lower() or "configuration" in description.lower():
            categories.append("PR.IP-1")

        return categories
