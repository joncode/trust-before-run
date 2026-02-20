"""
Trend analysis for baseline comparisons.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from ..models import Baseline


def analyze_trends(baselines: list[Baseline]) -> dict[str, Any]:
    """
    Analyze trends across multiple baselines.

    Args:
        baselines: List of baseline objects (should be sorted by timestamp)

    Returns:
        Dictionary with trend analysis
    """
    if not baselines:
        return {}

    trends: dict[str, Any] = {
        "total_findings": [],
        "critical_findings": [],
        "high_findings": [],
        "risk_scores": [],
        "timestamps": [],
    }

    for baseline in baselines:
        trends["total_findings"].append(baseline.summary.get("total", 0))
        trends["critical_findings"].append(baseline.summary.get("critical", 0))
        trends["high_findings"].append(baseline.summary.get("high", 0))
        trends["risk_scores"].append(baseline.risk_score)
        trends["timestamps"].append(baseline.timestamp.isoformat())

    # Calculate changes
    if len(trends["total_findings"]) > 1:
        trends["total_change"] = trends["total_findings"][-1] - trends["total_findings"][0]
        trends["risk_score_change"] = trends["risk_scores"][-1] - trends["risk_scores"][0]

    return trends


def load_baselines_from_dir(baseline_dir: Path) -> list[Baseline]:
    """
    Load all baselines from a directory.

    Args:
        baseline_dir: Directory containing baseline files

    Returns:
        List of baselines sorted by timestamp (oldest first)
    """
    from .storage import load_baseline

    baselines: list[Baseline] = []

    if not baseline_dir.exists():
        return baselines

    for baseline_file in baseline_dir.glob("*.json"):
        baseline = load_baseline(baseline_file)
        if baseline:
            baselines.append(baseline)

    # Sort by timestamp
    baselines.sort(key=lambda b: b.timestamp)

    return baselines
