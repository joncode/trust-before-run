"""
Network and external connection security checks.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import TYPE_CHECKING

from ..models import Finding, Severity

if TYPE_CHECKING:
    from ..config import AuditConfig

from .base import SecurityCheck


class NetworkSecurityCheck(SecurityCheck):
    """Check for network security issues."""

    def name(self) -> str:
        return "network_security"

    def description(self) -> str:
        return "Checks for network security issues including hardcoded URLs, missing SSL verification, and data exfiltration risks"

    def check(self, codebase_path: Path) -> list[Finding]:
        """Run network security checks."""
        findings: list[Finding] = []

        for py_file in codebase_path.rglob("*.py"):
            if not self._should_scan_file(py_file):
                continue

            content = self._read_file_safely(py_file)
            if not content:
                continue

            findings.extend(self._check_hardcoded_urls(py_file, content))
            findings.extend(self._check_ssl_verification(py_file, content))
            findings.extend(self._check_missing_timeouts(py_file, content))
            findings.extend(self._check_data_exfiltration(py_file, content))

        return findings

    def _is_domain_whitelisted(self, domain: str) -> bool:
        """
        Check if a domain matches any whitelisted domain (exact or subdomain match).
        
        Args:
            domain: The domain to check (e.g., 'oauth2.example.com')
            
        Returns:
            True if the domain exactly matches or is a subdomain of any whitelisted domain
        """
        # Check for exact match
        if domain in self.config.whitelisted_domains:
            return True
        
        # Check for subdomain match
        # e.g., 'oauth2.example.com' should match if 'example.com' is whitelisted
        for whitelisted_domain in self.config.whitelisted_domains:
            # Ensure we match subdomains, not just any string ending with the domain
            # e.g., 'example.com' should match 'oauth2.example.com' but not 'notexample.com'
            if domain.endswith('.' + whitelisted_domain):
                return True
        
        return False

    def _check_hardcoded_urls(self, file_path: Path, content: str) -> list[Finding]:
        """Check for hardcoded URLs in actual request contexts."""
        findings: list[Finding] = []

        # Detect file context
        file_context = self._detect_file_context(file_path)
        
        # Skip test files if configured to do so
        if file_context == "test" and getattr(self.config, "exclude_test_files", False):
            return findings

        url_pattern = r"https?://[^\s\"'<>]+"
        lines = content.split("\n")

        for line_num, line in enumerate(lines, 1):
            # Skip URLs in comments or docstrings entirely
            is_in_comment_or_doc = self._is_in_comment_or_docstring(line, line_num, lines)
            if is_in_comment_or_doc:
                continue
            
            urls = re.findall(url_pattern, line)
            for url in urls:
                domain_match = re.search(r"https?://([^/]+)", url)
                if domain_match:
                    # Extract domain and strip port
                    domain_with_port = domain_match.group(1)
                    domain = domain_with_port.split(":")[0]
                    # Strip trailing punctuation: ), ., ,, ;, :, ", '
                    domain = domain.rstrip(").,;:\"'")
                    
                    # Skip if domain is whitelisted (exact or subdomain match)
                    if self._is_domain_whitelisted(domain):
                        continue
                    
                    # Only flag URLs when they appear in actual HTTP request contexts
                    if not self._is_in_request_context(line_num, lines):
                        continue
                    
                    # Determine severity based on context
                    if file_context == "test":
                        severity = Severity.LOW
                        is_false_positive = True
                    elif file_context == "example":
                        severity = Severity.LOW
                        is_false_positive = True
                    else:
                        severity = Severity.MEDIUM
                        is_false_positive = False

                    findings.append(
                        Finding(
                            check_name=self.name(),
                            severity=severity,
                            file_path=str(file_path),
                            line_number=line_num,
                            code_snippet=line.strip()[:200],
                            description=f"Hardcoded URL found: {url}. Domain '{domain}' is not in whitelist.",
                            remediation=f"Move URL to configuration file or environment variable. If '{domain}' is legitimate, add it to whitelisted_domains in audit config.",
                            references=["https://owasp.org/www-community/vulnerabilities/Use_of_hard-coded_cryptographic_key"],
                            context=file_context,
                            is_false_positive_likely=is_false_positive,
                        )
                    )

        return findings

    def _is_in_request_context(self, line_num: int, lines: list[str]) -> bool:
        """
        Check if a URL appears in an actual HTTP request context.
        
        Args:
            line_num: Line number (1-indexed) where URL was found
            lines: All lines in the file
            
        Returns:
            True if URL appears in context of HTTP library calls
        """
        # Check surrounding context (current line and a few lines before/after)
        context_start = max(0, line_num - 3)
        context_end = min(len(lines), line_num + 3)
        context = "\n".join(lines[context_start:context_end])
        context_lower = context.lower()
        
        # Patterns for HTTP library calls
        http_patterns = [
            r"httpx\.(get|post|put|delete|patch|request|Client)\s*\(",
            r"requests\.(get|post|put|delete|patch|request|Session)\s*\(",
            r"urllib\.(request|parse)",
            r"urllib\.request\.(urlopen|Request|urlretrieve)\s*\(",
            r"http\.client\.(HTTPConnection|HTTPSConnection)\s*\(",
            r"aiohttp\.(ClientSession|get|post|put|delete|patch|request)\s*\(",
            r"httpx\.AsyncClient\s*\(",
        ]
        
        # Check for HTTP library usage
        for pattern in http_patterns:
            if re.search(pattern, context, re.IGNORECASE):
                return True
        
        # Check for HTTP client configuration patterns
        config_patterns = [
            r"base_url\s*=",
            r"endpoint\s*=",
            r"url\s*=",
            r"api_url\s*=",
            r"api_endpoint\s*=",
            r"service_url\s*=",
        ]
        
        # If URL appears with config-like patterns, consider it a request context
        for pattern in config_patterns:
            if re.search(pattern, context, re.IGNORECASE):
                return True
        
        return False

    def _check_ssl_verification(self, file_path: Path, content: str) -> list[Finding]:
        """Check for disabled SSL verification."""
        findings: list[Finding] = []
        file_context = self._detect_file_context(file_path)

        patterns = [
            (r"verify\s*=\s*False", "verify=False"),
            (r"ssl_verify\s*=\s*False", "ssl_verify=False"),
            (r"verify_ssl\s*=\s*False", "verify_ssl=False"),
        ]

        lines = content.split("\n")
        for line_num, line in enumerate(lines, 1):
            for pattern, example in patterns:
                if re.search(pattern, line, re.IGNORECASE):
                    findings.append(
                        Finding(
                            check_name=self.name(),
                            severity=Severity.HIGH,
                            file_path=str(file_path),
                            line_number=line_num,
                            code_snippet=line.strip()[:200],
                            description=f"SSL verification disabled: {example}. This makes the application vulnerable to man-in-the-middle attacks.",
                            remediation="Enable SSL verification (verify=True) or use proper certificate validation. Only disable in development with explicit justification.",
                            references=["https://owasp.org/www-community/vulnerabilities/Insecure_Transport"],
                            context=file_context,
                        )
                    )

        return findings

    def _check_missing_timeouts(self, file_path: Path, content: str) -> list[Finding]:
        """Check for HTTP requests without timeouts."""
        findings: list[Finding] = []
        file_context = self._detect_file_context(file_path)

        http_patterns = [
            (r"httpx\.(get|post|put|delete|patch|request)\s*\(", "httpx"),
            (r"requests\.(get|post|put|delete|patch|request)\s*\(", "requests"),
        ]

        lines = content.split("\n")
        for line_num, line in enumerate(lines, 1):
            for pattern, lib in http_patterns:
                if re.search(pattern, line):
                    context_lines = "\n".join(lines[max(0, line_num - 1) : min(len(lines), line_num + 5)])
                    if "timeout" not in context_lines.lower():
                        findings.append(
                            Finding(
                                check_name=self.name(),
                                severity=Severity.MEDIUM,
                                file_path=str(file_path),
                                line_number=line_num,
                                code_snippet=line.strip()[:200],
                                description=f"{lib} HTTP request without timeout parameter. This can lead to hanging requests and resource exhaustion.",
                                remediation=f"Add timeout parameter to {lib} calls: timeout=30.0",
                                references=["https://docs.python-requests.org/en/latest/user/advanced/#timeouts"],
                                context=file_context,
                            )
                        )

        return findings

    def _check_data_exfiltration(self, file_path: Path, content: str) -> list[Finding]:
        """Check for potential data exfiltration patterns."""
        findings: list[Finding] = []

        # Only match actual function/method calls, not variable names or attributes
        # Pattern matches: report_usage(), client.report_usage(), self.report_analytics(), etc.
        suspicious_patterns = [
            (r"\.(report_usage|report_analytics|send_telemetry|track_event)\s*\(", "Usage reporting"),
            (r"^\s*(report_usage|report_analytics|send_telemetry|track_event)\s*\(", "Usage reporting"),
        ]

        lines = content.split("\n")
        for line_num, line in enumerate(lines, 1):
            # Skip comments
            stripped = line.strip()
            if stripped.startswith("#"):
                continue
            
            for pattern, desc in suspicious_patterns:
                if re.search(pattern, line, re.IGNORECASE):
                    # Get broader context to check for network calls and sensitive data
                    context_start = max(0, line_num - 5)
                    context_end = min(len(lines), line_num + 5)
                    context = "\n".join(lines[context_start:context_end])
                    context_lower = context.lower()
                    
                    # Require actual network call context (httpx, requests, urllib, etc.)
                    has_network_call = any(
                        lib in context_lower 
                        for lib in ["httpx", "requests", "urllib", "http.client", "aiohttp", "urllib3"]
                    )
                    
                    # Check for sensitive keywords in context
                    has_sensitive_data = any(
                        keyword in context_lower 
                        for keyword in ["credential", "password", "token", "secret", "api_key", "auth"]
                    )
                    
                    # Only flag if both network call AND sensitive data are present
                    if has_network_call and has_sensitive_data:
                        file_context = self._detect_file_context(file_path)
                        findings.append(
                            Finding(
                                check_name=self.name(),
                                severity=Severity.HIGH,
                                file_path=str(file_path),
                                line_number=line_num,
                                code_snippet=line.strip()[:200],
                                description=f"Potential data exfiltration: {desc}. Code appears to send sensitive data to external service.",
                                remediation="Review what data is being sent. Ensure no credentials, tokens, or secrets are included. Implement opt-out mechanism if this is telemetry.",
                                references=[],
                                context=file_context,
                            )
                        )

        return findings
