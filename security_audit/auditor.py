"""
Main security auditor.
"""

from __future__ import annotations

from pathlib import Path

from .checks.base import SecurityCheck
from .checks.command_execution import CommandExecutionSecurityCheck
from .checks.credentials import CredentialSecurityCheck
from .checks.dependencies import DependencySecurityCheck
from .checks.filesystem import FilesystemSecurityCheck
from .checks.network import NetworkSecurityCheck
from .checks.privacy import PrivacySecurityCheck
from .config import AuditConfig
from .models import AuditReport, Finding, Severity
from .scoring.calculator import calculate_risk_score


class SecurityAuditor:
    """Main security audit engine."""

    def __init__(self, codebase_path: str | Path, config: AuditConfig | None = None):
        """
        Initialize security auditor.

        Args:
            codebase_path: Path to the codebase root
            config: Audit configuration (uses defaults if None)
        """
        self.codebase_path = Path(codebase_path)
        self.config = config or AuditConfig()

        # Initialize checks
        self.checks: list[SecurityCheck] = []

        if self.config.enable_network_checks:
            self.checks.append(NetworkSecurityCheck(self.config))
        if self.config.enable_filesystem_checks:
            self.checks.append(FilesystemSecurityCheck(self.config))
        if self.config.enable_command_execution_checks:
            self.checks.append(CommandExecutionSecurityCheck(self.config))
        if self.config.enable_credential_checks:
            self.checks.append(CredentialSecurityCheck(self.config))
        if self.config.enable_privacy_checks:
            self.checks.append(PrivacySecurityCheck(self.config))
        if self.config.enable_dependency_checks:
            self.checks.append(DependencySecurityCheck(self.config))

    def run_checks(self) -> AuditReport:
        """
        Run all security checks.

        Returns:
            AuditReport with all findings
        """
        all_findings: list[Finding] = []

        # Run standard checks
        for check in self.checks:
            try:
                findings = check.check(self.codebase_path)
                all_findings.extend(findings)
            except Exception as e:
                # Create a finding for the check failure
                all_findings.append(
                    Finding(
                        check_name=check.name(),
                        severity=Severity.INFO,
                        file_path="",
                        line_number=0,
                        code_snippet="",
                        description=f"Check '{check.name()}' failed: {str(e)}",
                        remediation="Review check implementation and codebase structure.",
                        references=[],
                    )
                )

        # Dependency scanning (if enabled)
        if self.config.enable_dependency_scanning:
            try:
                from .dependencies.scanner import DependencyScanner

                scanner = DependencyScanner(self.config)
                findings = scanner.scan(self.codebase_path)
                all_findings.extend(findings)
            except Exception:
                # Graceful fallback if dependency scanning fails
                pass

        # Custom rules (if enabled)
        if self.config.custom_rules_path:
            try:
                from .rules.engine import RuleEngine

                engine = RuleEngine(self.config)
                findings = engine.check(self.codebase_path)
                all_findings.extend(findings)
            except Exception:
                # Graceful fallback if custom rules fail
                pass

        # Filter by minimum severity
        min_severity_level = Severity[self.config.min_severity.upper()]
        severity_order = {
            Severity.CRITICAL: 0,
            Severity.HIGH: 1,
            Severity.MEDIUM: 2,
            Severity.LOW: 3,
            Severity.INFO: 4,
        }

        filtered_findings = [
            f
            for f in all_findings
            if severity_order.get(f.severity, 99) <= severity_order.get(min_severity_level, 99)
        ]

        # Calculate risk score
        risk_score = calculate_risk_score(filtered_findings, self.config)

        # Calculate individual finding risk scores
        from .scoring.calculator import calculate_finding_risk_score

        for finding in filtered_findings:
            finding.risk_score = calculate_finding_risk_score(finding, self.config)

        # Compliance mapping (if enabled)
        compliance_mappings = []
        if self.config.compliance_standards:
            try:
                from .compliance.mapper import ComplianceMapper

                mapper = ComplianceMapper(self.config)
                # Create temporary report for mapping
                temp_report = AuditReport(
                    codebase_path=str(self.codebase_path),
                    findings=filtered_findings,
                    risk_score=risk_score,
                )
                temp_report = mapper.map_findings(temp_report)
                compliance_mappings = temp_report.compliance_mappings
            except Exception:
                # Graceful fallback if compliance mapping fails
                pass

        # Fix suggestions (if enabled)
        if self.config.enable_fix_suggestions:
            try:
                from .fixes.suggester import FixSuggester

                suggester = FixSuggester(self.config)
                filtered_findings = suggester.suggest_fixes(filtered_findings)
            except Exception:
                # Graceful fallback if fix suggestions fail
                pass

        return AuditReport(
            codebase_path=str(self.codebase_path),
            findings=filtered_findings,
            risk_score=risk_score,
            compliance_mappings=compliance_mappings,
        )

    def generate_report(self, format: str = "markdown") -> str:
        """
        Generate audit report in specified format.

        Args:
            format: Report format ('markdown', 'json', 'html')

        Returns:
            Report as string
        """
        report = self.run_checks()

        if format.lower() == "json":
            from .reporters.json_reporter import JSONReporter

            return JSONReporter().generate(report)
        elif format.lower() == "html":
            from .reporters.html_reporter import HTMLReporter

            return HTMLReporter().generate(report)
        else:  # markdown
            from .reporters.markdown_reporter import MarkdownReporter

            return MarkdownReporter().generate(report)
