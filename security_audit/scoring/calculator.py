"""
Risk score calculation.
"""

from __future__ import annotations

from ..config import AuditConfig
from ..models import Finding, Severity


def calculate_risk_score(findings: list[Finding], config: AuditConfig) -> float:
    """
    Calculate overall risk score for a set of findings.
    
    Applies context-based multipliers and reduces duplicate counting.

    Args:
        findings: List of security findings
        config: Audit configuration with risk score weights

    Returns:
        Overall risk score (higher = more risky)
    """
    # Context multipliers (reduce weight for non-production code)
    context_multipliers = {
        "production": 1.0,
        "test": 0.1,  # Test files are 10% weight
        "example": 0.2,  # Example code is 20% weight
        "documentation": 0.0,  # Documentation is 0% weight (should be filtered out)
    }
    
    # Track similar findings to avoid double-counting
    seen_patterns: dict[str, int] = {}
    
    total_score = 0.0

    for finding in findings:
        # Skip likely false positives entirely
        if finding.is_false_positive_likely:
            continue
        
        # Apply context multiplier
        context = getattr(finding, "context", "production")
        multiplier = context_multipliers.get(context, 1.0)
        
        # Skip if multiplier is 0 (e.g., documentation)
        if multiplier == 0.0:
            continue
        
        severity_key = finding.severity.value.lower()
        base_weight = config.risk_score_weights.get(severity_key, 0.0)
        
        # Apply context multiplier
        weighted_score = base_weight * multiplier
        
        # Reduce duplicate findings from same pattern
        # Create a pattern key from file path and check name
        pattern_key = f"{finding.check_name}:{finding.file_path}"
        if pattern_key in seen_patterns:
            # Reduce weight for duplicates (second occurrence = 50%, third = 25%, etc.)
            duplicate_count = seen_patterns[pattern_key]
            duplicate_multiplier = 0.5 ** duplicate_count
            weighted_score *= duplicate_multiplier
        seen_patterns[pattern_key] = seen_patterns.get(pattern_key, 0) + 1
        
        total_score += weighted_score

        # Add individual finding risk score if set (also apply multipliers)
        if finding.risk_score > 0:
            total_score += finding.risk_score * multiplier

    return total_score


def calculate_finding_risk_score(finding: Finding, config: AuditConfig) -> float:
    """
    Calculate risk score for a single finding.

    Args:
        finding: Security finding
        config: Audit configuration

    Returns:
        Risk score for this finding
    """
    severity_key = finding.severity.value.lower()
    base_score = config.risk_score_weights.get(severity_key, 0.0)

    # Adjust based on metadata (exploitability, impact, etc.)
    exploitability = finding.metadata.get("exploitability", 1.0)
    impact = finding.metadata.get("impact", 1.0)

    adjusted_score = base_score * exploitability * impact

    return adjusted_score


def calculate_health_score(summary: dict[str, int]) -> float:
    """
    Calculate a 0-100 health score (higher = better) from severity counts.

    Uses logarithmic scaling to avoid overly harsh penalties and caps per severity level.
    Formula uses diminishing returns: each additional finding of same severity has less impact.

    Args:
        summary: A dict like AuditReport.summary

    Returns:
        Health score in [0, 100]
    """
    import math
    
    critical_count = int(summary.get("critical", 0))
    high_count = int(summary.get("high", 0))
    medium_count = int(summary.get("medium", 0))
    low_count = int(summary.get("low", 0))
    info_count = int(summary.get("info", 0))
    
    # Use logarithmic scaling with caps per severity level
    # Formula: penalty = base * log(1 + count) with max penalty per level
    # This means: 1 finding = base, 10 findings = base*2.4, 100 findings = base*4.6
    
    critical_penalty = min(30.0, 10.0 * math.log1p(critical_count))  # Cap at 30
    high_penalty = min(20.0, 8.0 * math.log1p(high_count))  # Cap at 20
    medium_penalty = min(15.0, 4.0 * math.log1p(medium_count))  # Cap at 15
    low_penalty = min(5.0, 1.5 * math.log1p(low_count))  # Cap at 5
    info_penalty = min(2.0, 0.5 * math.log1p(info_count))  # Cap at 2
    
    total_penalty = critical_penalty + high_penalty + medium_penalty + low_penalty + info_penalty
    
    # Cap total penalty at 100 to ensure health score doesn't go below 0
    health = max(0.0, 100.0 - min(100.0, total_penalty))
    
    return float(health)
