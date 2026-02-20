"""
HTML report generator.
"""

from __future__ import annotations

from .base import Reporter
from ..models import AuditReport, Severity


class HTMLReporter(Reporter):
    """Generate HTML reports."""

    def generate(self, report: AuditReport) -> str:
        """Generate HTML report."""
        html_parts: list[str] = []

        html_parts.append("<!DOCTYPE html>")
        html_parts.append("<html>")
        html_parts.append("<head>")
        html_parts.append('<meta charset="UTF-8">')
        html_parts.append("<title>Security Audit Report</title>")
        html_parts.append("<style>")
        html_parts.append("body { font-family: Arial, sans-serif; margin: 20px; }")
        html_parts.append("h1 { color: #333; }")
        html_parts.append("h2 { color: #666; margin-top: 30px; }")
        html_parts.append(".critical { color: #d32f2f; }")
        html_parts.append(".high { color: #f57c00; }")
        html_parts.append(".medium { color: #fbc02d; }")
        html_parts.append(".low { color: #388e3c; }")
        html_parts.append(".info { color: #1976d2; }")
        html_parts.append(".finding { border: 1px solid #ddd; padding: 15px; margin: 10px 0; }")
        html_parts.append("code { background: #f5f5f5; padding: 2px 5px; }")
        html_parts.append("pre { background: #f5f5f5; padding: 10px; overflow-x: auto; }")
        html_parts.append("</style>")
        html_parts.append("</head>")
        html_parts.append("<body>")

        html_parts.append("<h1>Security Audit Report</h1>")
        html_parts.append(f"<p><strong>Codebase:</strong> <code>{report.codebase_path}</code></p>")
        html_parts.append(f"<p><strong>Health Score:</strong> {report.health_score:.0f}/100</p>")
        if report.risk_score > 0:
            html_parts.append(f"<p><strong>Risk Score:</strong> {report.risk_score:.1f}</p>")

        html_parts.append("<h2>Executive Summary</h2>")
        html_parts.append("<ul>")
        html_parts.append(f"<li><strong>Total Findings:</strong> {report.summary['total']}</li>")
        html_parts.append(f"<li><strong>Critical:</strong> {report.summary['critical']}</li>")
        html_parts.append(f"<li><strong>High:</strong> {report.summary['high']}</li>")
        html_parts.append(f"<li><strong>Medium:</strong> {report.summary['medium']}</li>")
        html_parts.append(f"<li><strong>Low:</strong> {report.summary['low']}</li>")
        html_parts.append(f"<li><strong>Info:</strong> {report.summary['info']}</li>")
        html_parts.append("</ul>")

        # Group by severity
        findings_by_severity: dict[Severity, list] = {
            Severity.CRITICAL: [],
            Severity.HIGH: [],
            Severity.MEDIUM: [],
            Severity.LOW: [],
            Severity.INFO: [],
        }

        for finding in report.findings:
            findings_by_severity[finding.severity].append(finding)

        for severity in [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO]:
            findings = findings_by_severity[severity]
            if not findings:
                continue

            severity_class = severity.value.lower()
            html_parts.append(f'<h2 class="{severity_class}">{severity.value} Severity Findings</h2>')

            for i, finding in enumerate(findings, 1):
                html_parts.append('<div class="finding">')
                html_parts.append(f"<h3>{i}. {finding.check_name}</h3>")
                html_parts.append(f"<p><strong>File:</strong> <code>{finding.file_path}</code></p>")
                if finding.line_number > 0:
                    html_parts.append(f"<p><strong>Line:</strong> {finding.line_number}</p>")
                html_parts.append(f"<p><strong>Description:</strong> {finding.description}</p>")
                if finding.code_snippet:
                    html_parts.append("<p><strong>Code:</strong></p>")
                    html_parts.append("<pre><code>")
                    html_parts.append(self._escape_html(finding.code_snippet))
                    html_parts.append("</code></pre>")
                html_parts.append(f"<p><strong>Remediation:</strong> {finding.remediation}</p>")
                if finding.references:
                    html_parts.append("<p><strong>References:</strong></p>")
                    html_parts.append("<ul>")
                    for ref in finding.references:
                        html_parts.append(f'<li><a href="{ref}">{ref}</a></li>')
                    html_parts.append("</ul>")
                html_parts.append("</div>")

        html_parts.append("</body>")
        html_parts.append("</html>")

        return "\n".join(html_parts)

    def _escape_html(self, text: str) -> str:
        """Escape HTML special characters."""
        return (
            text.replace("&", "&amp;")
            .replace("<", "&lt;")
            .replace(">", "&gt;")
            .replace('"', "&quot;")
            .replace("'", "&#x27;")
        )
