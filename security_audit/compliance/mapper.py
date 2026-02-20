"""
Compliance mapping engine.
"""

from __future__ import annotations

from ..config import AuditConfig
from ..models import AuditReport, ComplianceMapping, Finding
from .cwe import CWETop25Standard
from .nist import NISTCSFStandard
from .owasp import OWASPTop10Standard
from .pci_dss import PCIDSSStandard
from .standards import ComplianceStandard


class ComplianceMapper:
    """Maps findings to compliance standards."""

    def __init__(self, config: AuditConfig):
        """
        Initialize compliance mapper.

        Args:
            config: Audit configuration
        """
        self.config = config
        self.standards: dict[str, ComplianceStandard] = {
            "owasp-top10": OWASPTop10Standard(),
            "cwe-top25": CWETop25Standard(),
            "pci-dss": PCIDSSStandard(),
            "nist-csf": NISTCSFStandard(),
        }

    def map_findings(self, report: AuditReport) -> AuditReport:
        """
        Map findings to compliance standards.

        Args:
            report: Audit report with findings

        Returns:
            Report with compliance mappings added
        """
        if not self.config.compliance_standards:
            return report

        # Map each finding to compliance standards
        compliance_mappings: dict[str, dict[str, list[str]]] = {}

        for finding in report.findings:
            for standard_name in self.config.compliance_standards:
                standard = self.standards.get(standard_name.lower())
                if not standard:
                    continue

                categories = standard.map_finding(finding.check_name, finding.description)
                if categories:
                    if standard_name not in compliance_mappings:
                        compliance_mappings[standard_name] = {}
                    for category in categories:
                        if category not in compliance_mappings[standard_name]:
                            compliance_mappings[standard_name][category] = []
                        finding_id = f"{finding.file_path}:{finding.line_number}"
                        compliance_mappings[standard_name][category].append(finding_id)
                        finding.compliance_mappings[standard_name] = categories

        # Create ComplianceMapping objects
        report.compliance_mappings = []
        for standard_name, categories in compliance_mappings.items():
            standard = self.standards.get(standard_name.lower())
            if standard:
                for category_obj in standard.get_categories():
                    if category_obj.id in categories:
                        mapping = ComplianceMapping(
                            standard=standard_name,
                            category=category_obj.id,
                            requirement=category_obj.name,
                            description=category_obj.description,
                            finding_ids=categories[category_obj.id],
                        )
                        report.compliance_mappings.append(mapping)

        return report
