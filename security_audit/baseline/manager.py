"""
Baseline management operations.
"""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

from ..config import AuditConfig
from ..models import AuditReport, Baseline, Finding
from .storage import load_baseline, save_baseline
from .trends import analyze_trends, load_baselines_from_dir


class BaselineManager:
    """Manages baseline operations."""

    def __init__(self, config: AuditConfig):
        """
        Initialize baseline manager.

        Args:
            config: Audit configuration
        """
        self.config = config
        self.baseline_dir = config.baseline_dir or Path(".audit_baselines")

    def save_baseline(self, report: AuditReport, file_path: Path | None = None) -> None:
        """
        Save current audit report as baseline.

        Args:
            report: Audit report to save
            file_path: Optional path to save baseline (defaults to timestamped file in baseline_dir)
        """
        if file_path is None:
            timestamp = datetime.now(UTC).strftime("%Y%m%d_%H%M%S")
            file_path = self.baseline_dir / f"baseline_{timestamp}.json"

        baseline = Baseline(
            codebase_path=report.codebase_path,
            timestamp=datetime.now(UTC),
            findings=report.findings,
            risk_score=report.risk_score,
            summary=report.summary,
            metadata={"audit_framework_version": "1.0"},
        )

        save_baseline(baseline, file_path)

    def compare(
        self, current_report: AuditReport, baseline_path: Path
    ) -> dict[str, Any] | None:
        """
        Compare current report against a baseline.

        Args:
            current_report: Current audit report
            baseline_path: Path to baseline file

        Returns:
            Comparison dictionary with new/fixed/unchanged counts, or None if baseline not found
        """
        baseline = load_baseline(baseline_path)
        if not baseline:
            return None

        # Create finding identifiers for comparison
        def finding_id(f: Finding) -> str:
            return f"{f.file_path}:{f.line_number}:{f.check_name}"

        baseline_ids = {finding_id(f) for f in baseline.findings}
        current_ids = {finding_id(f) for f in current_report.findings}

        new_ids = current_ids - baseline_ids
        fixed_ids = baseline_ids - current_ids
        unchanged_ids = baseline_ids & current_ids

        # Mark findings with baseline status
        for finding in current_report.findings:
            fid = finding_id(finding)
            if fid in new_ids:
                finding.baseline_status = "new"
            elif fid in unchanged_ids:
                finding.baseline_status = "unchanged"

        return {
            "new_count": len(new_ids),
            "fixed_count": len(fixed_ids),
            "unchanged_count": len(unchanged_ids),
            "new_findings": [f for f in current_report.findings if finding_id(f) in new_ids],
            "fixed_findings": [f for f in baseline.findings if finding_id(f) in fixed_ids],
        }

    def get_trends(self, codebase_path: str | None = None) -> dict[str, Any]:
        """
        Get trend analysis for a codebase.

        Args:
            codebase_path: Optional codebase path to filter baselines

        Returns:
            Trend analysis dictionary
        """
        baselines = load_baselines_from_dir(self.baseline_dir)

        if codebase_path:
            baselines = [b for b in baselines if b.codebase_path == codebase_path]

        return analyze_trends(baselines)
