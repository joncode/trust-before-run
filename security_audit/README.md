# Security Audit Framework

A comprehensive, reusable security auditing system for codebases.

## Features

### Core Security Checks
- Network security (external connections, SSL, data exfiltration)
- Filesystem security (path traversal, unsafe operations)
- Command execution security (shell injection, unsafe subprocess)
- Credential security (hardcoded secrets, plaintext storage)
- Privacy checks (data collection, telemetry)
- Dependency security (unpinned versions, known vulnerabilities)

### Enhanced Features

1. **Risk Scoring** - Calculate overall risk scores and prioritize findings
2. **Baseline Comparison** - Track security improvements over time
3. **Dependency Scanning** - Scan for known CVEs using pip-audit and safety
4. **Custom Rules** - Define YAML-based custom security rules
5. **Compliance Checking** - Map findings to OWASP, CWE, PCI-DSS, NIST standards
6. **Fix Suggestions** - Automated fix suggestions with safe application

## Quick Start

```bash
# Basic audit
python -m security_audit.cli /path/to/codebase

# With risk scoring
python -m security_audit.cli /path/to/codebase --show-risk-score --prioritize

# Generate HTML report
python -m security_audit.cli /path/to/codebase --format html --output report.html
```

## Installation

```bash
# Core functionality (no external dependencies required)
# Just use the security_audit module

# Optional dependencies for enhanced features
pip install pip-audit safety pyyaml
```

## Usage Examples

See the [examples directory](examples/) for detailed usage examples:
- [Baseline Comparison](examples/baseline_comparison.md)
- [Custom Rules](examples/custom_rules.yaml)
- [Compliance Reports](examples/compliance_report.md)
- [Fix Suggestions](examples/fix_suggestions.md)

## CLI Options

### Basic Options
- `--format FORMAT` - Output format: markdown, json, html
- `--output PATH` - Output file path
- `--min-severity LEVEL` - Minimum severity: CRITICAL, HIGH, MEDIUM, LOW, INFO
- `--exclude PATTERN` - Exclude paths (can be specified multiple times)

### Risk Scoring
- `--show-risk-score` - Display overall risk score
- `--prioritize` - Sort findings by priority
- `--action-plan` - Generate prioritized action plan

### Baseline
- `--save-baseline PATH` - Save current audit as baseline
- `--compare-baseline PATH` - Compare against baseline
- `--trend-analysis` - Show trends over time
- `--baseline-dir DIR` - Directory for baseline storage

### Dependencies
- `--check-dependencies` - Enable dependency scanning
- `--vulnerability-db TOOL` - Tool: pip-audit, safety, both
- `--skip-dependencies` - Disable dependency scanning

### Custom Rules
- `--custom-rules PATH` - Path to custom rules YAML
- `--generate-rule-template` - Generate rule template file

### Compliance
- `--compliance STANDARDS` - Comma-separated: owasp-top10,cwe-top25,pci-dss,nist-csf
- `--compliance-matrix` - Show compliance across all standards

### Fixes
- `--suggest-fixes` - Show fix suggestions
- `--auto-fix` - Apply safe fixes automatically
- `--dry-run` - Preview fixes without applying
- `--backup` - Create backups before fixing

## Architecture

```
security_audit/
├── baseline/          # Baseline comparison & trends
├── compliance/        # Compliance standard mappings
├── dependencies/      # Dependency vulnerability scanning
├── fixes/            # Fix suggestions & application
├── rules/            # Custom security rules
├── scoring/          # Risk scoring & prioritization
├── checks/           # Core security checks
├── reporters/        # Report generators
├── auditor.py        # Main audit engine
├── cli.py            # Command-line interface
├── config.py         # Configuration
└── models.py         # Data models
```

## API Usage

```python
from security_audit import SecurityAuditor
from security_audit.config import AuditConfig

# Create configuration
config = AuditConfig()
config.enable_dependency_scanning = True
config.compliance_standards = ["owasp-top10"]

# Run audit
auditor = SecurityAuditor("/path/to/codebase", config)
report = auditor.run_checks()

# Access findings
for finding in report.findings:
    print(f"{finding.severity}: {finding.description}")

# Generate report
markdown_report = auditor.generate_report("markdown")
```

## Testing

```bash
# Run all tests
pytest tests/

# Run specific test module
pytest tests/test_scoring.py

# Run with coverage
pytest tests/ --cov=security_audit
```

## Contributing

Contributions welcome! Areas for improvement:
- Additional security checks
- More compliance standards
- Enhanced fix suggestions
- Better pattern matching
- Performance optimizations

## License

[Specify your license here]
