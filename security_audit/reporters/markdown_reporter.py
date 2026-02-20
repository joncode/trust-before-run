"""
Markdown report generator.
"""

from __future__ import annotations

from .base import Reporter
from ..models import AuditReport, Severity


class MarkdownReporter(Reporter):
    """Generate markdown reports."""

    def generate(self, report: AuditReport) -> str:
        """Generate markdown report."""
        lines: list[str] = []

        # Header
        lines.append("# Security Audit Report")
        lines.append("")
        lines.append(f"**Codebase:** `{report.codebase_path}`")
        lines.append(f"**Health Score:** {report.health_score:.0f}/100")
        if report.risk_score > 0:
            lines.append(f"**Risk Score:** {report.risk_score:.1f}")
        lines.append("")

        # Summary
        lines.append("## Executive Summary")
        lines.append("")
        lines.append(f"- **Total Findings:** {report.summary['total']}")
        lines.append(f"- **Critical:** {report.summary['critical']}")
        lines.append(f"- **High:** {report.summary['high']}")
        lines.append(f"- **Medium:** {report.summary['medium']}")
        lines.append(f"- **Low:** {report.summary['low']}")
        lines.append(f"- **Info:** {report.summary['info']}")
        lines.append("")

        # Compliance section
        if report.compliance_mappings:
            lines.append("## Compliance Summary")
            lines.append("")
            for mapping in report.compliance_mappings:
                lines.append(f"### {mapping.standard.upper()}")
                lines.append(f"- **Category:** {mapping.category}")
                lines.append(f"- **Findings:** {len(mapping.finding_ids)}")
                lines.append("")

        # Group findings by severity
        findings_by_severity: dict[Severity, list] = {
            Severity.CRITICAL: [],
            Severity.HIGH: [],
            Severity.MEDIUM: [],
            Severity.LOW: [],
            Severity.INFO: [],
        }

        for finding in report.findings:
            findings_by_severity[finding.severity].append(finding)

        # Detailed findings
        for severity in [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO]:
            findings = findings_by_severity[severity]
            if not findings:
                continue

            lines.append(f"## {severity.value} Severity Findings")
            lines.append("")

            for i, finding in enumerate(findings, 1):
                lines.append(f"### {i}. {finding.check_name}")
                lines.append("")
                lines.append(f"**File:** `{finding.file_path}`")
                if finding.line_number > 0:
                    lines.append(f"**Line:** {finding.line_number}")
                if finding.risk_score > 0:
                    lines.append(f"**Risk Score:** {finding.risk_score:.1f}")
                if finding.baseline_status:
                    lines.append(f"**Status:** {finding.baseline_status}")
                lines.append("")
                lines.append(f"**Description:** {finding.description}")
                lines.append("")
                if finding.code_snippet:
                    lines.append("**Code:**")
                    lines.append("```python")
                    lines.append(finding.code_snippet)
                    lines.append("```")
                    lines.append("")
                lines.append(f"**Remediation:** {finding.remediation}")
                lines.append("")
                if finding.fix_suggestion:
                    lines.append("**Fix Suggestion:**")
                    lines.append(f"- {finding.fix_suggestion.description}")
                    lines.append(f"- Safety Level: {finding.fix_suggestion.safety_level}")
                    lines.append(f"- Confidence: {finding.fix_suggestion.confidence:.0%}")
                    if finding.fix_suggestion.code_after:
                        lines.append("```python")
                        lines.append(finding.fix_suggestion.code_after)
                        lines.append("```")
                    lines.append("")
                if finding.compliance_mappings:
                    lines.append("**Compliance:**")
                    for standard, categories in finding.compliance_mappings.items():
                        lines.append(f"- {standard}: {', '.join(categories)}")
                    lines.append("")
                if finding.references:
                    lines.append("**References:**")
                    for ref in finding.references:
                        lines.append(f"- {ref}")
                    lines.append("")
                lines.append("---")
                lines.append("")

        return "\n".join(lines)
