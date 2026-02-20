# Architecture Overview

## System Design

The Security Audit Tool is designed as a modular, extensible static analysis framework.

## Core Components

### 1. Security Checks (`security_audit/checks/`)

Modular security check implementations:
- **Network Security**: External connections, SSL, data exfiltration
- **Filesystem Security**: Path traversal, unsafe operations
- **Command Execution**: Shell injection, unsafe subprocess
- **Credentials**: Hardcoded secrets, encryption
- **Privacy**: Data collection, telemetry
- **Dependencies**: Package vulnerabilities

### 2. Risk Scoring (`security_audit/scoring/`)

- **Calculator**: Computes overall risk scores
- **Prioritizer**: Sorts findings by severity and impact

### 3. Baseline Management (`security_audit/baseline/`)

- **Storage**: JSON-based baseline persistence
- **Manager**: Save/load/compare operations
- **Trends**: Historical analysis

### 4. Dependency Scanning (`security_audit/dependencies/`)

- **Scanner Interface**: Abstract base for scanners
- **pip-audit Integration**: CVE scanning via pip-audit
- **safety Integration**: Alternative CVE scanner

### 5. Custom Rules (`security_audit/rules/`)

- **Parser**: YAML rule parsing
- **Engine**: Rule execution
- **Patterns**: Regex and AST matching
- **Validators**: Rule validation

### 6. Compliance Mapping (`security_audit/compliance/`)

- **Standards**: OWASP, CWE, PCI-DSS, NIST definitions
- **Mapper**: Finding-to-standard mapping
- **Scoring**: Compliance score calculation

### 7. Fix Suggestions (`security_audit/fixes/`)

- **Suggester**: Generate fix recommendations
- **Transformer**: Code transformation utilities
- **Applier**: Safe fix application
- **Validator**: Fix validation

### 8. Reporters (`security_audit/reporters/`)

- **Markdown**: Human-readable reports
- **JSON**: Machine-readable output
- **HTML**: Visual reports

## Data Flow

```
CLI Arguments
    ↓
AuditConfig
    ↓
SecurityAuditor
    ↓
┌─────────────────────────────────┐
│  Security Checks                │
│  - Network                      │
│  - Filesystem                   │
│  - Command Execution            │
│  - Credentials                  │
│  - Privacy                      │
│  - Dependencies                 │
└─────────────────────────────────┘
    ↓
┌─────────────────────────────────┐
│  Optional Enhancements          │
│  - Dependency Scanning          │
│  - Custom Rules                  │
│  - Compliance Mapping           │
│  - Fix Suggestions              │
└─────────────────────────────────┘
    ↓
Risk Scoring
    ↓
AuditReport
    ↓
Reporter (Markdown/JSON/HTML)
    ↓
Output
```

## Extension Points

### Adding New Security Checks

1. Create a class inheriting from `SecurityCheck`
2. Implement `check()` method
3. Register in `SecurityAuditor.__init__()`

### Adding New Compliance Standards

1. Create a class inheriting from `SecurityStandard`
2. Implement `get_categories()` and `map_finding()`
3. Register in `ComplianceMapper`

### Adding New Reporters

1. Create a class inheriting from `Reporter`
2. Implement `generate()` method
3. Register in `SecurityAuditor.generate_report()`

## Configuration

All configuration is centralized in `AuditConfig`:
- Check enable/disable flags
- Path exclusions
- Risk score weights
- Feature toggles

## Error Handling

- Check failures create INFO-level findings
- Optional dependencies gracefully degrade
- Invalid configurations provide clear errors

## Performance Considerations

- File scanning is optimized with path exclusions
- Baseline comparisons cache results
- Pattern matching uses efficient regex
