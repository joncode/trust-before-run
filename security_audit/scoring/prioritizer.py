"""
Finding prioritization logic.
"""

from __future__ import annotations

from ..models import Finding


def prioritize_findings(
    findings: list[Finding],
    factors: list[str] | None = None,
) -> list[Finding]:
    """
    Prioritize findings based on multiple factors.

    Args:
        findings: List of security findings
        factors: List of factors to consider (default: ["severity", "risk_score", "exploitability"])

    Returns:
        Sorted list of findings (highest priority first)
    """
    if factors is None:
        factors = ["severity", "risk_score", "exploitability"]

    severity_order = {
        "CRITICAL": 0,
        "HIGH": 1,
        "MEDIUM": 2,
        "LOW": 3,
        "INFO": 4,
    }

    def get_priority(finding: Finding) -> tuple:
        """Calculate priority tuple for sorting."""
        priority_parts: list[float] = []

        for factor in factors:
            if factor == "severity":
                priority_parts.append(float(severity_order.get(finding.severity.value, 99)))
            elif factor == "risk_score":
                priority_parts.append(-finding.risk_score)  # Negative for descending sort
            elif factor == "exploitability":
                exploitability = finding.metadata.get("exploitability", 1.0)
                priority_parts.append(-exploitability)
            elif factor == "impact":
                impact = finding.metadata.get("impact", 1.0)
                priority_parts.append(-impact)
            elif factor == "prevalence":
                prevalence = finding.metadata.get("prevalence", 1.0)
                priority_parts.append(-prevalence)

        return tuple(priority_parts)

    return sorted(findings, key=get_priority)


def generate_action_plan(findings: list[Finding], limit: int = 10) -> list[Finding]:
    """
    Generate prioritized action plan with top findings.

    Args:
        findings: List of security findings
        limit: Maximum number of findings to include

    Returns:
        Top priority findings for action plan
    """
    prioritized = prioritize_findings(findings)
    return prioritized[:limit]
