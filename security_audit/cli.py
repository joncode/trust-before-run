#!/usr/bin/env python3
"""
Command-line interface for security audit framework.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .auditor import SecurityAuditor
from .config import AuditConfig
from .scoring.prioritizer import generate_action_plan, prioritize_findings


def main() -> int:
    """Main CLI entry point."""
    parser = argparse.ArgumentParser(description="Security Audit Framework")
    parser.add_argument("codebase_path", type=str, help="Path to codebase to audit")
    parser.add_argument(
        "--format",
        choices=["markdown", "json", "html"],
        default="markdown",
        help="Output format (default: markdown)",
    )
    parser.add_argument(
        "--output",
        type=str,
        help="Output file path (default: stdout)",
    )
    parser.add_argument(
        "--min-severity",
        choices=["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"],
        default="INFO",
        help="Minimum severity to report (default: INFO)",
    )
    parser.add_argument(
        "--exclude",
        action="append",
        help="Glob patterns to exclude (can be specified multiple times)",
    )
    parser.add_argument(
        "--no-default-excludes",
        action="store_true",
        help="Disable default exclude patterns",
    )

    # Risk Scoring (#3)
    parser.add_argument(
        "--show-risk-score",
        action="store_true",
        help="Display overall risk score",
    )
    parser.add_argument(
        "--prioritize",
        action="store_true",
        help="Sort findings by priority",
    )
    parser.add_argument(
        "--action-plan",
        action="store_true",
        help="Generate prioritized action plan",
    )

    # Baseline (#1)
    parser.add_argument(
        "--save-baseline",
        type=str,
        metavar="PATH",
        help="Save current audit as baseline",
    )
    parser.add_argument(
        "--compare-baseline",
        type=str,
        metavar="PATH",
        help="Compare against baseline",
    )
    parser.add_argument(
        "--trend-analysis",
        action="store_true",
        help="Show trends over time",
    )
    parser.add_argument(
        "--baseline-dir",
        type=str,
        metavar="DIR",
        help="Directory for baseline storage",
    )

    # Dependencies (#5)
    parser.add_argument(
        "--check-dependencies",
        action="store_true",
        help="Enable dependency scanning",
    )
    parser.add_argument(
        "--vulnerability-db",
        choices=["pip-audit", "safety", "both"],
        default="both",
        help="Choose vulnerability database tool",
    )
    parser.add_argument(
        "--skip-dependencies",
        action="store_true",
        help="Disable dependency scanning",
    )

    # Custom Rules (#7)
    parser.add_argument(
        "--custom-rules",
        type=str,
        metavar="PATH",
        help="Path to custom rules YAML file",
    )
    parser.add_argument(
        "--generate-rule-template",
        action="store_true",
        help="Generate rule template file",
    )

    # Compliance (#10)
    parser.add_argument(
        "--compliance",
        type=str,
        metavar="STANDARDS",
        help="Comma-separated compliance standards (e.g., owasp-top10,cwe-top25)",
    )
    parser.add_argument(
        "--compliance-matrix",
        action="store_true",
        help="Show compliance across all standards",
    )

    # Fixes (#9)
    parser.add_argument(
        "--suggest-fixes",
        action="store_true",
        help="Show fix suggestions",
    )
    parser.add_argument(
        "--auto-fix",
        action="store_true",
        help="Apply safe fixes automatically",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Show what would be fixed (no changes)",
    )
    parser.add_argument(
        "--backup",
        action="store_true",
        help="Create backups before fixing",
    )

    args = parser.parse_args()

    # Validate codebase path
    codebase_path = Path(args.codebase_path)
    if not codebase_path.exists():
        print(f"Error: Codebase path does not exist: {codebase_path}", file=sys.stderr)
        return 1

    # Create config
    config = AuditConfig()
    config.min_severity = args.min_severity
    if args.exclude:
        config.exclude_paths = list(args.exclude)
    config.use_default_excludes = not args.no_default_excludes

    # Configure new features
    if args.check_dependencies:
        config.enable_dependency_scanning = True
    if args.skip_dependencies:
        config.enable_dependency_scanning = False
    if args.vulnerability_db:
        config.dependency_scanner = args.vulnerability_db
    if args.custom_rules:
        config.custom_rules_path = Path(args.custom_rules)
    if args.baseline_dir:
        config.baseline_dir = Path(args.baseline_dir)
    if args.compliance:
        config.compliance_standards = [s.strip() for s in args.compliance.split(",")]
    if args.suggest_fixes:
        config.enable_fix_suggestions = True
    if args.auto_fix:
        config.auto_fix_enabled = True
        config.fix_backup_enabled = args.backup

    # Handle rule template generation
    if args.generate_rule_template:
        from .rules.parser import generate_rule_template

        template_path = Path("custom_rules_template.yaml")
        generate_rule_template(template_path)
        print(f"Rule template generated: {template_path}", file=sys.stderr)
        return 0

    # Run audit
    try:
        auditor = SecurityAuditor(codebase_path, config)
        report = auditor.run_checks()

        # Apply prioritization if requested
        if args.prioritize or args.action_plan:
            report.findings = prioritize_findings(report.findings)

        # Generate action plan if requested
        if args.action_plan:
            action_plan = generate_action_plan(report.findings)
            if args.output:
                output_path = Path(args.output)
                with output_path.open("w", encoding="utf-8") as f:
                    f.write("# Prioritized Action Plan\n\n")
                    for i, finding in enumerate(action_plan, 1):
                        f.write(f"## {i}. {finding.check_name} - {finding.severity.value}\n\n")
                        f.write(f"**File:** `{finding.file_path}`:{finding.line_number}\n\n")
                        f.write(f"{finding.description}\n\n")
                        f.write(f"**Remediation:** {finding.remediation}\n\n")
                        f.write("---\n\n")
                print(f"Action plan written to: {output_path}", file=sys.stderr)
                return 0

        # Handle baseline operations
        if args.save_baseline or args.compare_baseline or args.trend_analysis:
            from .baseline.manager import BaselineManager

            manager = BaselineManager(config)

            if args.save_baseline:
                baseline_path = Path(args.save_baseline)
                manager.save_baseline(report, baseline_path)
                print(f"Baseline saved to: {baseline_path}", file=sys.stderr)

            if args.compare_baseline:
                baseline_path = Path(args.compare_baseline)
                comparison = manager.compare(report, baseline_path)
                if comparison:
                    print("\n## Baseline Comparison\n", file=sys.stderr)
                    print(f"New findings: {comparison['new_count']}", file=sys.stderr)
                    print(f"Fixed findings: {comparison['fixed_count']}", file=sys.stderr)
                    print(f"Unchanged findings: {comparison['unchanged_count']}", file=sys.stderr)

        # Handle compliance checking
        if args.compliance or args.compliance_matrix:
            from .compliance.mapper import ComplianceMapper

            mapper = ComplianceMapper(config)
            report = mapper.map_findings(report)

            if args.compliance_matrix:
                print("\n## Compliance Matrix\n", file=sys.stderr)
                for mapping in report.compliance_mappings:
                    print(f"{mapping.standard}: {mapping.category} - {len(mapping.finding_ids)} findings", file=sys.stderr)

        # Handle fix suggestions
        if args.suggest_fixes or args.auto_fix:
            from .fixes.suggester import FixSuggester

            suggester = FixSuggester(config)
            report.findings = suggester.suggest_fixes(report.findings)

            if args.auto_fix and not args.dry_run:
                from .fixes.applier import FixApplier

                applier = FixApplier(config)
                applied = applier.apply_fixes(report.findings, codebase_path)
                print(f"Applied {applied} fixes", file=sys.stderr)

        # Show risk score if requested
        if args.show_risk_score:
            print(f"Health Score: {report.health_score:.0f}/100", file=sys.stderr)
            print(f"Risk Score: {report.risk_score:.1f}", file=sys.stderr)

        if report.health_score >= 90:
            verdict = "Likely safe to run (still review findings)"
        elif report.health_score >= 75:
            verdict = "Mostly safe, proceed with caution"
        elif report.health_score >= 50:
            verdict = "Caution: review before running"
        else:
            verdict = "High risk: do not run without remediation / sandboxing"

        print(f"Verdict: {verdict}", file=sys.stderr)

        # Generate report
        report_text = auditor.generate_report(args.format)

        # Write output
        if args.output:
            output_path = Path(args.output)
            output_path.write_text(report_text, encoding="utf-8")
            print(f"Report written to: {output_path}", file=sys.stderr)
        else:
            print(report_text)

        return 0
    except Exception as e:
        print(f"Error running audit: {e}", file=sys.stderr)
        import traceback

        traceback.print_exc()
        return 1


if __name__ == "__main__":
    sys.exit(main())
