"""
Data models for security audit findings.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any


class Severity(str, Enum):
    """Severity levels for security findings."""

    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"

    def __str__(self) -> str:
        return self.value


@dataclass
class FixSuggestion:
    """A suggested fix for a security finding."""

    description: str
    code_before: str
    code_after: str
    confidence: float  # 0.0 to 1.0
    safety_level: str  # "safe", "review", "risky"
    requires_manual_review: bool = False

    def to_dict(self) -> dict[str, Any]:
        """Convert fix suggestion to dictionary."""
        return {
            "description": self.description,
            "code_before": self.code_before,
            "code_after": self.code_after,
            "confidence": self.confidence,
            "safety_level": self.safety_level,
            "requires_manual_review": self.requires_manual_review,
        }


@dataclass
class Finding:
    """A security finding from an audit check."""

    check_name: str
    severity: Severity
    file_path: str
    line_number: int
    code_snippet: str
    description: str
    remediation: str
    references: list[str] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)
    # New fields for enhancements
    risk_score: float = 0.0
    health_score: float = 100.0
    compliance_mappings: dict[str, list[str]] = field(default_factory=dict)
    fix_suggestion: FixSuggestion | None = None
    baseline_status: str | None = None  # "new", "fixed", "unchanged"
    context: str = "production"  # "test", "documentation", "example", "production"
    is_false_positive_likely: bool = False

    def to_dict(self) -> dict[str, Any]:
        """Convert finding to dictionary."""
        result = {
            "check_name": self.check_name,
            "severity": self.severity.value,
            "file_path": self.file_path,
            "line_number": self.line_number,
            "code_snippet": self.code_snippet,
            "description": self.description,
            "remediation": self.remediation,
            "references": self.references,
            "metadata": self.metadata,
            "risk_score": self.risk_score,
            "health_score": self.health_score,
            "compliance_mappings": self.compliance_mappings,
            "baseline_status": self.baseline_status,
            "context": self.context,
            "is_false_positive_likely": self.is_false_positive_likely,
        }
        if self.fix_suggestion:
            result["fix_suggestion"] = self.fix_suggestion.to_dict()
        return result


@dataclass
class Baseline:
    """A saved baseline for comparison."""

    codebase_path: str
    timestamp: datetime
    findings: list[Finding]
    risk_score: float
    summary: dict[str, int]
    health_score: float = 100.0
    summary: dict[str, int]
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        """Convert baseline to dictionary."""
        return {
            "version": "1.0",
            "codebase_path": self.codebase_path,
            "timestamp": self.timestamp.isoformat(),
            "risk_score": self.risk_score,
            "health_score": self.health_score,
            "summary": self.summary,
            "findings": [f.to_dict() for f in self.findings],
            "metadata": self.metadata,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Baseline:
        """Create baseline from dictionary."""
        from .models import Finding

        findings = []
        for f_data in data.get("findings", []):
            finding = Finding(
                check_name=f_data["check_name"],
                severity=Severity[f_data["severity"]],
                file_path=f_data["file_path"],
                line_number=f_data["line_number"],
                code_snippet=f_data["code_snippet"],
                description=f_data["description"],
                remediation=f_data["remediation"],
                references=f_data.get("references", []),
                metadata=f_data.get("metadata", {}),
                risk_score=f_data.get("risk_score", 0.0),
                compliance_mappings=f_data.get("compliance_mappings", {}),
                baseline_status=f_data.get("baseline_status"),
                context=f_data.get("context", "production"),
                is_false_positive_likely=f_data.get("is_false_positive_likely", False),
            )
            findings.append(finding)

        timestamp_str = data.get("timestamp", "")
        timestamp = datetime.fromisoformat(timestamp_str) if timestamp_str else datetime.now()

        return cls(
            codebase_path=data.get("codebase_path", ""),
            timestamp=timestamp,
            findings=findings,
            risk_score=data.get("risk_score", 0.0),
            health_score=data.get("health_score", 100.0),
            summary=data.get("summary", {}),
            metadata=data.get("metadata", {}),
        )


@dataclass
class ComplianceMapping:
    """Compliance standard mapping."""

    standard: str  # "owasp-top10", "cwe-top25", etc.
    category: str  # "A01:2021", "CWE-79", etc.
    requirement: str
    description: str
    finding_ids: list[str] = field(default_factory=list)  # Finding identifiers

    def to_dict(self) -> dict[str, Any]:
        """Convert compliance mapping to dictionary."""
        return {
            "standard": self.standard,
            "category": self.category,
            "requirement": self.requirement,
            "description": self.description,
            "finding_ids": self.finding_ids,
        }


@dataclass
class AuditReport:
    """Complete audit report with all findings."""

    codebase_path: str
    findings: list[Finding]
    summary: dict[str, int] = field(default_factory=dict)
    risk_score: float = 0.0
    health_score: float = 100.0
    compliance_mappings: list[ComplianceMapping] = field(default_factory=list)

    def __post_init__(self) -> None:
        """Calculate summary statistics."""
        self.summary = {
            "total": len(self.findings),
            "critical": sum(1 for f in self.findings if f.severity == Severity.CRITICAL),
            "high": sum(1 for f in self.findings if f.severity == Severity.HIGH),
            "medium": sum(1 for f in self.findings if f.severity == Severity.MEDIUM),
            "low": sum(1 for f in self.findings if f.severity == Severity.LOW),
            "info": sum(1 for f in self.findings if f.severity == Severity.INFO),
        }

        from .scoring.calculator import calculate_health_score

        self.health_score = calculate_health_score(self.summary)

    def to_dict(self) -> dict[str, Any]:
        """Convert report to dictionary."""
        return {
            "codebase_path": self.codebase_path,
            "summary": self.summary,
            "risk_score": self.risk_score,
            "health_score": self.health_score,
            "findings": [f.to_dict() for f in self.findings],
            "compliance_mappings": [cm.to_dict() for cm in self.compliance_mappings],
        }
