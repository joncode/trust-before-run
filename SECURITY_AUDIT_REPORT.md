# Security Audit Report

**Codebase:** `.`

## Executive Summary

- **Total Findings:** 298
- **Critical:** 0
- **High:** 70
- **Medium:** 228
- **Low:** 0
- **Info:** 0

## HIGH Severity Findings

### 1. network_security

**File:** `core/framework/runtime/shared_state.py`
**Line:** 204

**Description:** Potential data exfiltration: Usage reporting. Code appears to send sensitive data to external service.

**Code:**
```python
# Get old value for change tracking
```

**Remediation:** Review what data is being sent. Ensure no credentials, tokens, or secrets are included. Implement opt-out mechanism if this is telemetry.

---

### 2. network_security

**File:** `core/framework/storage/concurrent.py`
**Line:** 138

**Description:** Potential data exfiltration: Usage reporting. Code appears to send sensitive data to external service.

**Code:**
```python
if lock_key in self._lru_tracking:
```

**Remediation:** Review what data is being sent. Ensure no credentials, tokens, or secrets are included. Implement opt-out mechanism if this is telemetry.

---

### 3. network_security

**File:** `core/framework/storage/concurrent.py`
**Line:** 139

**Description:** Potential data exfiltration: Usage reporting. Code appears to send sensitive data to external service.

**Code:**
```python
self._lru_tracking.move_to_end(lock_key)
```

**Remediation:** Review what data is being sent. Ensure no credentials, tokens, or secrets are included. Implement opt-out mechanism if this is telemetry.

---

### 4. network_security

**File:** `core/framework/storage/concurrent.py`
**Line:** 146

**Description:** Potential data exfiltration: Usage reporting. Code appears to send sensitive data to external service.

**Code:**
```python
# CRITICAL: Only add "run:" locks to the strong-ref LRU tracking.
```

**Remediation:** Review what data is being sent. Ensure no credentials, tokens, or secrets are included. Implement opt-out mechanism if this is telemetry.

---

### 5. network_security

**File:** `core/framework/storage/concurrent.py`
**Line:** 150

**Description:** Potential data exfiltration: Usage reporting. Code appears to send sensitive data to external service.

**Code:**
```python
if len(self._lru_tracking) >= self._max_locks:
```

**Remediation:** Review what data is being sent. Ensure no credentials, tokens, or secrets are included. Implement opt-out mechanism if this is telemetry.

---

### 6. network_security

**File:** `core/framework/storage/concurrent.py`
**Line:** 153

**Description:** Potential data exfiltration: Usage reporting. Code appears to send sensitive data to external service.

**Code:**
```python
self._lru_tracking.popitem(last=False)
```

**Remediation:** Review what data is being sent. Ensure no credentials, tokens, or secrets are included. Implement opt-out mechanism if this is telemetry.

---

### 7. network_security

**File:** `core/framework/storage/concurrent.py`
**Line:** 156

**Description:** Potential data exfiltration: Usage reporting. Code appears to send sensitive data to external service.

**Code:**
```python
self._lru_tracking[lock_key] = lock
```

**Remediation:** Review what data is being sent. Ensure no credentials, tokens, or secrets are included. Implement opt-out mechanism if this is telemetry.

---

### 8. network_security

**File:** `core/framework/storage/concurrent.py`
**Line:** 235

**Description:** Potential data exfiltration: Usage reporting. Code appears to send sensitive data to external service.

**Code:**
```python
if lock_key in self._lru_tracking:
```

**Remediation:** Review what data is being sent. Ensure no credentials, tokens, or secrets are included. Implement opt-out mechanism if this is telemetry.

---

### 9. network_security

**File:** `core/framework/storage/concurrent.py`
**Line:** 236

**Description:** Potential data exfiltration: Usage reporting. Code appears to send sensitive data to external service.

**Code:**
```python
self._lru_tracking.move_to_end(lock_key)
```

**Remediation:** Review what data is being sent. Ensure no credentials, tokens, or secrets are included. Implement opt-out mechanism if this is telemetry.

---

### 10. network_security

**File:** `core/framework/credentials/aden/provider.py`
**Line:** 177

**Description:** Potential data exfiltration: Usage reporting. Code appears to send sensitive data to external service.

**Code:**
```python
if self._report_usage:
```

**Remediation:** Review what data is being sent. Ensure no credentials, tokens, or secrets are included. Implement opt-out mechanism if this is telemetry.

---

### 11. network_security

**File:** `core/framework/credentials/aden/provider.py`
**Line:** 178

**Description:** Potential data exfiltration: Usage reporting. Code appears to send sensitive data to external service.

**Code:**
```python
self._client.report_usage(
```

**Remediation:** Review what data is being sent. Ensure no credentials, tokens, or secrets are included. Implement opt-out mechanism if this is telemetry.

---

### 12. network_security

**File:** `core/framework/credentials/aden/provider.py`
**Line:** 336

**Description:** Potential data exfiltration: Usage reporting. Code appears to send sensitive data to external service.

**Code:**
```python
if self._report_usage:
```

**Remediation:** Review what data is being sent. Ensure no credentials, tokens, or secrets are included. Implement opt-out mechanism if this is telemetry.

---

### 13. network_security

**File:** `core/framework/credentials/aden/provider.py`
**Line:** 337

**Description:** Potential data exfiltration: Usage reporting. Code appears to send sensitive data to external service.

**Code:**
```python
self._client.report_usage(
```

**Remediation:** Review what data is being sent. Ensure no credentials, tokens, or secrets are included. Implement opt-out mechanism if this is telemetry.

---

### 14. network_security

**File:** `checks/network.py`
**Line:** 88

**Description:** SSL verification disabled: verify=False. This makes the application vulnerable to man-in-the-middle attacks.

**Code:**
```python
(r"verify\s*=\s*False", "verify=False"),
```

**Remediation:** Enable SSL verification (verify=True) or use proper certificate validation. Only disable in development with explicit justification.

**References:**
- https://owasp.org/www-community/vulnerabilities/Insecure_Transport

---

### 15. network_security

**File:** `checks/network.py`
**Line:** 88

**Description:** SSL verification disabled: VERIFY=False. This makes the application vulnerable to man-in-the-middle attacks.

**Code:**
```python
(r"verify\s*=\s*False", "verify=False"),
```

**Remediation:** Enable SSL verification (verify=True) or use proper certificate validation. Only disable in development with explicit justification.

**References:**
- https://owasp.org/www-community/vulnerabilities/Insecure_Transport

---

### 16. network_security

**File:** `checks/network.py`
**Line:** 89

**Description:** SSL verification disabled: verify=False. This makes the application vulnerable to man-in-the-middle attacks.

**Code:**
```python
(r"ssl_verify\s*=\s*False", "ssl_verify=False"),
```

**Remediation:** Enable SSL verification (verify=True) or use proper certificate validation. Only disable in development with explicit justification.

**References:**
- https://owasp.org/www-community/vulnerabilities/Insecure_Transport

---

### 17. network_security

**File:** `checks/network.py`
**Line:** 89

**Description:** SSL verification disabled: ssl_verify=False. This makes the application vulnerable to man-in-the-middle attacks.

**Code:**
```python
(r"ssl_verify\s*=\s*False", "ssl_verify=False"),
```

**Remediation:** Enable SSL verification (verify=True) or use proper certificate validation. Only disable in development with explicit justification.

**References:**
- https://owasp.org/www-community/vulnerabilities/Insecure_Transport

---

### 18. network_security

**File:** `checks/network.py`
**Line:** 89

**Description:** SSL verification disabled: VERIFY=False. This makes the application vulnerable to man-in-the-middle attacks.

**Code:**
```python
(r"ssl_verify\s*=\s*False", "ssl_verify=False"),
```

**Remediation:** Enable SSL verification (verify=True) or use proper certificate validation. Only disable in development with explicit justification.

**References:**
- https://owasp.org/www-community/vulnerabilities/Insecure_Transport

---

### 19. network_security

**File:** `checks/network.py`
**Line:** 90

**Description:** SSL verification disabled: verify_ssl=False. This makes the application vulnerable to man-in-the-middle attacks.

**Code:**
```python
(r"verify_ssl\s*=\s*False", "verify_ssl=False"),
```

**Remediation:** Enable SSL verification (verify=True) or use proper certificate validation. Only disable in development with explicit justification.

**References:**
- https://owasp.org/www-community/vulnerabilities/Insecure_Transport

---

### 20. network_security

**File:** `checks/network.py`
**Line:** 91

**Description:** SSL verification disabled: verify=False. This makes the application vulnerable to man-in-the-middle attacks.

**Code:**
```python
(r"VERIFY\s*=\s*False", "VERIFY=False"),
```

**Remediation:** Enable SSL verification (verify=True) or use proper certificate validation. Only disable in development with explicit justification.

**References:**
- https://owasp.org/www-community/vulnerabilities/Insecure_Transport

---

### 21. network_security

**File:** `checks/network.py`
**Line:** 91

**Description:** SSL verification disabled: VERIFY=False. This makes the application vulnerable to man-in-the-middle attacks.

**Code:**
```python
(r"VERIFY\s*=\s*False", "VERIFY=False"),
```

**Remediation:** Enable SSL verification (verify=True) or use proper certificate validation. Only disable in development with explicit justification.

**References:**
- https://owasp.org/www-community/vulnerabilities/Insecure_Transport

---

### 22. network_security

**File:** `security_audit/checks/network.py`
**Line:** 170

**Description:** Potential data exfiltration: Usage reporting. Code appears to send sensitive data to external service.

**Code:**
```python
remediation="Review what data is being sent. Ensure no credentials, tokens, or secrets are included. Implement opt-out mechanism if this is telemetry.",
```

**Remediation:** Review what data is being sent. Ensure no credentials, tokens, or secrets are included. Implement opt-out mechanism if this is telemetry.

---

### 23. command_execution_security

**File:** `security_audit/checks/command_execution.py`
**Line:** 148

**Description:** os.system() is unsafe and deprecated. It always uses shell=True and provides no control over process execution.

**Code:**
```python
description="os.system() is unsafe and deprecated. It always uses shell=True and provides no control over process execution.",
```

**Remediation:** Replace with subprocess.run() with explicit arguments and shell=False.

**References:**
- https://docs.python.org/3/library/subprocess.html#security-considerations

---

### 24. credential_security

**File:** `tools/src/aden_tools/credentials/base.py`
**Line:** 477

**Description:** Key printing that may expose encryption keys. Keys should never be logged or printed.

**Code:**
```python
>>> print(info['api_key_instructions'])
```

**Remediation:** Remove key from logs. Use masked representation (e.g., '***') if key information must be shown.

---

### 25. credential_security

**File:** `core/tests/test_hallucination_detection.py`
**Line:** 213

**Description:** Potential plaintext storage of key. Credentials should be encrypted before storage.

**Code:**
```python
memory.write("dict", {"key": "value"})
```

**Remediation:** Use encryption (e.g., Fernet, SecretStr) before writing credentials to disk. Never store credentials in plaintext.

**References:**
- https://owasp.org/www-community/vulnerabilities/Insecure_Storage

---

### 26. credential_security

**File:** `core/examples/mcp_integration_example.py`
**Line:** 37

**Description:** Key printing that may expose encryption keys. Keys should never be logged or printed.

**Code:**
```python
print(f"\nAvailable tools: {list(tools.keys())}")
```

**Remediation:** Remove key from logs. Use masked representation (e.g., '***') if key information must be shown.

---

### 27. credential_security

**File:** `core/examples/mcp_integration_example.py`
**Line:** 89

**Description:** Key printing that may expose encryption keys. Keys should never be logged or printed.

**Code:**
```python
print(f"Available tools: {list(tools.keys())}")
```

**Remediation:** Remove key from logs. Use masked representation (e.g., '***') if key information must be shown.

---

### 28. credential_security

**File:** `core/demos/github_outreach_demo.py`
**Line:** 124

**Description:** Key logging that may expose encryption keys. Keys should never be logged or printed.

**Code:**
```python
logger.info("ADEN_API_KEY not set, using local credential storage")
```

**Remediation:** Remove key from logs. Use masked representation (e.g., '***') if key information must be shown.

---

### 29. credential_security

**File:** `core/demos/event_loop_wss_demo.py`
**Line:** 101

**Description:** Key logging that may expose encryption keys. Keys should never be logged or printed.

**Code:**
```python
logger.info("ADEN_API_KEY not set, using local credential storage")
```

**Remediation:** Remove key from logs. Use masked representation (e.g., '***') if key information must be shown.

---

### 30. credential_security

**File:** `core/demos/org_demo.py`
**Line:** 110

**Description:** Key logging that may expose encryption keys. Keys should never be logged or printed.

**Code:**
```python
logger.info("ADEN_API_KEY not set, using local credential storage")
```

**Remediation:** Remove key from logs. Use masked representation (e.g., '***') if key information must be shown.

---

### 31. credential_security

**File:** `core/framework/runner/runner.py`
**Line:** 53

**Description:** Key logging that may expose encryption keys. Keys should never be logged or printed.

**Code:**
```python
logger.debug("Loaded HIVE_CREDENTIAL_KEY from shell config")
```

**Remediation:** Remove key from logs. Use masked representation (e.g., '***') if key information must be shown.

---

### 32. credential_security

**File:** `core/framework/runner/runner.py`
**Line:** 616

**Description:** Key printing that may expose encryption keys. Keys should never be logged or printed.

**Code:**
```python
print(f"Warning: {api_key_env} not set. LLM calls will fail.")
```

**Remediation:** Remove key from logs. Use masked representation (e.g., '***') if key information must be shown.

---

### 33. credential_security

**File:** `core/framework/runner/runner.py`
**Line:** 617

**Description:** Key printing that may expose encryption keys. Keys should never be logged or printed.

**Code:**
```python
print(f"Set it with: export {api_key_env}=your-api-key")
```

**Remediation:** Remove key from logs. Use masked representation (e.g., '***') if key information must be shown.

---

### 34. credential_security

**File:** `core/framework/runner/cli.py`
**Line:** 357

**Description:** Key printing that may expose encryption keys. Keys should never be logged or printed.

**Code:**
```python
print(f"\n{key}:")
```

**Remediation:** Remove key from logs. Use masked representation (e.g., '***') if key information must be shown.

---

### 35. credential_security

**File:** `core/framework/runner/cli.py`
**Line:** 366

**Description:** Key printing that may expose encryption keys. Keys should never be logged or printed.

**Code:**
```python
print(f"{key}: {val_str}")
```

**Remediation:** Remove key from logs. Use masked representation (e.g., '***') if key information must be shown.

---

### 36. credential_security

**File:** `core/framework/runner/cli.py`
**Line:** 646

**Description:** Key printing that may expose encryption keys. Keys should never be logged or printed.

**Code:**
```python
print(f"\n[{key}]:")
```

**Remediation:** Remove key from logs. Use masked representation (e.g., '***') if key information must be shown.

---

### 37. credential_security

**File:** `core/framework/runner/cli.py`
**Line:** 875

**Description:** Key printing that may expose encryption keys. Keys should never be logged or printed.

**Code:**
```python
print("✓ Parsed as key=value")
```

**Remediation:** Remove key from logs. Use masked representation (e.g., '***') if key information must be shown.

---

### 38. credential_security

**File:** `core/framework/runner/cli.py`
**Line:** 889

**Description:** Key printing that may expose encryption keys. Keys should never be logged or printed.

**Code:**
```python
print("Please try JSON format: {...} or key=value format")
```

**Remediation:** Remove key from logs. Use masked representation (e.g., '***') if key information must be shown.

---

### 39. credential_security

**File:** `core/framework/runner/cli.py`
**Line:** 946

**Description:** Key printing that may expose encryption keys. Keys should never be logged or printed.

**Code:**
```python
print(f"  {key}: {val_str}")
```

**Remediation:** Remove key from logs. Use masked representation (e.g., '***') if key information must be shown.

---

### 40. credential_security

**File:** `core/framework/graph/validator.py`
**Line:** 236

**Description:** Key logging that may expose encryption keys. Keys should never be logged or printed.

**Code:**
```python
logger.warning(f"Output key '{key}' may contain code - verify this is expected")
```

**Remediation:** Remove key from logs. Use masked representation (e.g., '***') if key information must be shown.

---

### 41. credential_security

**File:** `core/framework/graph/edge.py`
**Line:** 183

**Description:** Key logging that may expose encryption keys. Keys should never be logged or printed.

**Code:**
```python
logger.warning(f"         Available context keys: {list(context.keys())}")
```

**Remediation:** Remove key from logs. Use masked representation (e.g., '***') if key information must be shown.

---

### 42. credential_security

**File:** `core/framework/graph/event_loop_node.py`
**Line:** 439

**Description:** Potential plaintext storage of key. Credentials should be encrypted before storage.

**Code:**
```python
ctx.memory.write(key, value, validate=False)
```

**Remediation:** Use encryption (e.g., Fernet, SecretStr) before writing credentials to disk. Never store credentials in plaintext.

**References:**
- https://owasp.org/www-community/vulnerabilities/Insecure_Storage

---

### 43. credential_security

**File:** `core/framework/graph/output_cleaner.py`
**Line:** 124

**Description:** Key logging that may expose encryption keys. Keys should never be logged or printed.

**Code:**
```python
logger.warning("⚠ CEREBRAS_API_KEY not found, output cleaning will be disabled")
```

**Remediation:** Remove key from logs. Use masked representation (e.g., '***') if key information must be shown.

---

### 44. credential_security

**File:** `core/framework/graph/test_output_cleaner_live.py`
**Line:** 24

**Description:** Key printing that may expose encryption keys. Keys should never be logged or printed.

**Code:**
```python
print("\n⚠ Skipping: CEREBRAS_API_KEY not found in environment")
```

**Remediation:** Remove key from logs. Use masked representation (e.g., '***') if key information must be shown.

---

### 45. credential_security

**File:** `core/framework/graph/test_output_cleaner_live.py`
**Line:** 96

**Description:** Key printing that may expose encryption keys. Keys should never be logged or printed.

**Code:**
```python
print("\n\n--- Scenario 2: Multiple Keys, JSON String ---")
```

**Remediation:** Remove key from logs. Use masked representation (e.g., '***') if key information must be shown.

---

### 46. credential_security

**File:** `core/framework/graph/test_output_cleaner_live.py`
**Line:** 211

**Description:** Key printing that may expose encryption keys. Keys should never be logged or printed.

**Code:**
```python
print("✓ Detected missing keys")
```

**Remediation:** Remove key from logs. Use masked representation (e.g., '***') if key information must be shown.

---

### 47. credential_security

**File:** `core/framework/graph/node.py`
**Line:** 1138

**Description:** Potential plaintext storage of key. Credentials should be encrypted before storage.

**Code:**
```python
ctx.memory.write(key, value, validate=False)
```

**Remediation:** Use encryption (e.g., Fernet, SecretStr) before writing credentials to disk. Never store credentials in plaintext.

**References:**
- https://owasp.org/www-community/vulnerabilities/Insecure_Storage

---

### 48. credential_security

**File:** `core/framework/graph/node.py`
**Line:** 1142

**Description:** Potential plaintext storage of key. Credentials should be encrypted before storage.

**Code:**
```python
ctx.memory.write(key, ctx.input_data[key], validate=False)
```

**Remediation:** Use encryption (e.g., Fernet, SecretStr) before writing credentials to disk. Never store credentials in plaintext.

**References:**
- https://owasp.org/www-community/vulnerabilities/Insecure_Storage

---

### 49. credential_security

**File:** `core/framework/graph/node.py`
**Line:** 1147

**Description:** Potential plaintext storage of key. Credentials should be encrypted before storage.

**Code:**
```python
ctx.memory.write(key, stripped_content, validate=False)
```

**Remediation:** Use encryption (e.g., Fernet, SecretStr) before writing credentials to disk. Never store credentials in plaintext.

**References:**
- https://owasp.org/www-community/vulnerabilities/Insecure_Storage

---

### 50. credential_security

**File:** `core/framework/graph/node.py`
**Line:** 1153

**Description:** Potential plaintext storage of key. Credentials should be encrypted before storage.

**Code:**
```python
ctx.memory.write(key, stripped_content, validate=False)
```

**Remediation:** Use encryption (e.g., Fernet, SecretStr) before writing credentials to disk. Never store credentials in plaintext.

**References:**
- https://owasp.org/www-community/vulnerabilities/Insecure_Storage

---

### 51. credential_security

**File:** `core/framework/graph/node.py`
**Line:** 1178

**Description:** Potential plaintext storage of key. Credentials should be encrypted before storage.

**Code:**
```python
#     ctx.memory.write(key, stripped_content)
```

**Remediation:** Use encryption (e.g., Fernet, SecretStr) before writing credentials to disk. Never store credentials in plaintext.

**References:**
- https://owasp.org/www-community/vulnerabilities/Insecure_Storage

---

### 52. credential_security

**File:** `core/framework/graph/node.py`
**Line:** 1184

**Description:** Potential plaintext storage of key. Credentials should be encrypted before storage.

**Code:**
```python
ctx.memory.write(key, stripped_content, validate=False)
```

**Remediation:** Use encryption (e.g., Fernet, SecretStr) before writing credentials to disk. Never store credentials in plaintext.

**References:**
- https://owasp.org/www-community/vulnerabilities/Insecure_Storage

---

### 53. credential_security

**File:** `core/framework/graph/node.py`
**Line:** 1799

**Description:** Potential plaintext storage of key. Credentials should be encrypted before storage.

**Code:**
```python
ctx.memory.write(key, result)
```

**Remediation:** Use encryption (e.g., Fernet, SecretStr) before writing credentials to disk. Never store credentials in plaintext.

**References:**
- https://owasp.org/www-community/vulnerabilities/Insecure_Storage

---

### 54. credential_security

**File:** `core/framework/graph/node.py`
**Line:** 801

**Description:** Key logging that may expose encryption keys. Keys should never be logged or printed.

**Code:**
```python
logger.warning(f"[compaction] Truncated '{key}' from {longest_len} to {new_len} chars")
```

**Remediation:** Remove key from logs. Use masked representation (e.g., '***') if key information must be shown.

---

### 55. credential_security

**File:** `core/framework/graph/executor.py`
**Line:** 255

**Description:** Potential plaintext storage of key. Credentials should be encrypted before storage.

**Code:**
```python
memory.write(key, value)
```

**Remediation:** Use encryption (e.g., Fernet, SecretStr) before writing credentials to disk. Never store credentials in plaintext.

**References:**
- https://owasp.org/www-community/vulnerabilities/Insecure_Storage

---

### 56. credential_security

**File:** `core/framework/graph/executor.py`
**Line:** 261

**Description:** Potential plaintext storage of key. Credentials should be encrypted before storage.

**Code:**
```python
memory.write(key, value)
```

**Remediation:** Use encryption (e.g., Fernet, SecretStr) before writing credentials to disk. Never store credentials in plaintext.

**References:**
- https://owasp.org/www-community/vulnerabilities/Insecure_Storage

---

### 57. credential_security

**File:** `core/framework/graph/executor.py`
**Line:** 926

**Description:** Potential plaintext storage of key. Credentials should be encrypted before storage.

**Code:**
```python
memory.write(key, value, validate=False)
```

**Remediation:** Use encryption (e.g., Fernet, SecretStr) before writing credentials to disk. Never store credentials in plaintext.

**References:**
- https://owasp.org/www-community/vulnerabilities/Insecure_Storage

---

### 58. credential_security

**File:** `core/framework/graph/executor.py`
**Line:** 946

**Description:** Potential plaintext storage of key. Credentials should be encrypted before storage.

**Code:**
```python
memory.write(key, value, validate=False)
```

**Remediation:** Use encryption (e.g., Fernet, SecretStr) before writing credentials to disk. Never store credentials in plaintext.

**References:**
- https://owasp.org/www-community/vulnerabilities/Insecure_Storage

---

### 59. credential_security

**File:** `core/framework/graph/executor.py`
**Line:** 334

**Description:** Key logging that may expose encryption keys. Keys should never be logged or printed.

**Code:**
```python
self.logger.info(f"   Inputs: {node_spec.input_keys}")
```

**Remediation:** Remove key from logs. Use masked representation (e.g., '***') if key information must be shown.

---

### 60. credential_security

**File:** `core/framework/graph/executor.py`
**Line:** 335

**Description:** Key logging that may expose encryption keys. Keys should never be logged or printed.

**Code:**
```python
self.logger.info(f"   Outputs: {node_spec.output_keys}")
```

**Remediation:** Remove key from logs. Use masked representation (e.g., '***') if key information must be shown.

---

### 61. credential_security

**File:** `core/framework/graph/executor.py`
**Line:** 356

**Description:** Key logging that may expose encryption keys. Keys should never be logged or printed.

**Code:**
```python
self.logger.info(f"      {key}: {value_str}")
```

**Remediation:** Remove key from logs. Use masked representation (e.g., '***') if key information must be shown.

---

### 62. credential_security

**File:** `core/framework/graph/executor.py`
**Line:** 430

**Description:** Key logging that may expose encryption keys. Keys should never be logged or printed.

**Code:**
```python
self.logger.info(f"      {key}: {value_str}")
```

**Remediation:** Remove key from logs. Use masked representation (e.g., '***') if key information must be shown.

---

### 63. credential_security

**File:** `core/framework/runtime/shared_state.py`
**Line:** 327

**Description:** Potential plaintext storage of key. Credentials should be encrypted before storage.

**Code:**
```python
await self.write(key, value, execution_id, stream_id, isolation, scope)
```

**Remediation:** Use encryption (e.g., Fernet, SecretStr) before writing credentials to disk. Never store credentials in plaintext.

**References:**
- https://owasp.org/www-community/vulnerabilities/Insecure_Storage

---

### 64. credential_security

**File:** `core/framework/testing/prompts.py`
**Line:** 87

**Description:** Key printing that may expose encryption keys. Keys should never be logged or printed.

**Code:**
```python
print("   Set OPENAI_API_KEY or ANTHROPIC_API_KEY for real testing\\n")
```

**Remediation:** Remove key from logs. Use masked representation (e.g., '***') if key information must be shown.

---

### 65. credential_security

**File:** `core/framework/credentials/store.py`
**Line:** 663

**Description:** Key logging that may expose encryption keys. Keys should never be logged or printed.

**Code:**
```python
logger.info("ADEN_API_KEY not set, using local-only credential storage")
```

**Remediation:** Remove key from logs. Use masked representation (e.g., '***') if key information must be shown.

---

### 66. credential_security

**File:** `core/framework/runtime/tests/test_agent_runtime.py`
**Line:** 168

**Description:** Potential plaintext storage of key. Credentials should be encrypted before storage.

**Code:**
```python
await mem1.write("key", "value1")
```

**Remediation:** Use encryption (e.g., Fernet, SecretStr) before writing credentials to disk. Never store credentials in plaintext.

**References:**
- https://owasp.org/www-community/vulnerabilities/Insecure_Storage

---

### 67. credential_security

**File:** `core/framework/runtime/tests/test_agent_runtime.py`
**Line:** 169

**Description:** Potential plaintext storage of key. Credentials should be encrypted before storage.

**Code:**
```python
await mem2.write("key", "value2")
```

**Remediation:** Use encryption (e.g., Fernet, SecretStr) before writing credentials to disk. Never store credentials in plaintext.

**References:**
- https://owasp.org/www-community/vulnerabilities/Insecure_Storage

---

### 68. privacy_security

**File:** `checks/privacy.py`
**Line:** 97

**Description:** Potential SSN logging. PII should never be logged as it may violate privacy regulations.

**Code:**
```python
(r'logger\.(info|debug|warning|error)\s*\([^)]*ssn|social', "SSN"),
```

**Remediation:** Remove PII from logs or use masking/redaction. Log only identifiers or hashes, not actual PII values.

**References:**
- https://owasp.org/www-community/vulnerabilities/Privacy_Violation

---

### 69. privacy_security

**File:** `templates/marketing_agent/agent.py`
**Line:** 52

**Description:** Potential SSN logging. PII should never be logged as it may violate privacy regulations.

**Code:**
```python
id="social-length",
```

**Remediation:** Remove PII from logs or use masking/redaction. Log only identifiers or hashes, not actual PII values.

**References:**
- https://owasp.org/www-community/vulnerabilities/Privacy_Violation

---

### 70. privacy_security

**File:** `templates/marketing_agent/agent.py`
**Line:** 53

**Description:** Potential SSN logging. PII should never be logged as it may violate privacy regulations.

**Code:**
```python
description="Social media content should be under 280 characters",
```

**Remediation:** Remove PII from logs or use masking/redaction. Log only identifiers or hashes, not actual PII values.

**References:**
- https://owasp.org/www-community/vulnerabilities/Privacy_Violation

---

## MEDIUM Severity Findings

### 1. network_security

**File:** `tools/tests/test_credentials.py`
**Line:** 282

**Description:** Hardcoded URL found: https://example.com. Domain 'example.com' is not in whitelist.

**Code:**
```python
help_url="https://example.com",
```

**Remediation:** Move URL to configuration file or environment variable. If 'example.com' is legitimate, add it to whitelisted_domains in audit config.

**References:**
- https://owasp.org/www-community/vulnerabilities/Use_of_hard-coded_cryptographic_key

---

### 2. network_security

**File:** `tools/tests/test_credentials.py`
**Line:** 291

**Description:** Hardcoded URL found: https://example.com. Domain 'example.com' is not in whitelist.

**Code:**
```python
assert spec.help_url == "https://example.com"
```

**Remediation:** Move URL to configuration file or environment variable. If 'example.com' is legitimate, add it to whitelisted_domains in audit config.

**References:**
- https://owasp.org/www-community/vulnerabilities/Use_of_hard-coded_cryptographic_key

---

### 3. network_security

**File:** `tools/tests/tools/test_web_scrape_tool.py`
**Line:** 18

**Description:** Hardcoded URL found: https://example.com/page. Domain 'example.com' is not in whitelist.

**Code:**
```python
def _make_playwright_mocks(html, status=200, final_url="https://example.com/page"):
```

**Remediation:** Move URL to configuration file or environment variable. If 'example.com' is legitimate, add it to whitelisted_domains in audit config.

**References:**
- https://owasp.org/www-community/vulnerabilities/Use_of_hard-coded_cryptographic_key

---

### 4. network_security

**File:** `tools/tests/tools/test_web_scrape_tool.py`
**Line:** 61

**Description:** Hardcoded URL found: https://example.com. Domain 'example.com' is not in whitelist.

**Code:**
```python
mock_cm, _, _ = _make_playwright_mocks(html, final_url="https://example.com")
```

**Remediation:** Move URL to configuration file or environment variable. If 'example.com' is legitimate, add it to whitelisted_domains in audit config.

**References:**
- https://owasp.org/www-community/vulnerabilities/Use_of_hard-coded_cryptographic_key

---

### 5. network_security

**File:** `tools/tests/tools/test_web_scrape_tool.py`
**Line:** 75

**Description:** Hardcoded URL found: https://example.com. Domain 'example.com' is not in whitelist.

**Code:**
```python
mock_cm, _, _ = _make_playwright_mocks(html, final_url="https://example.com")
```

**Remediation:** Move URL to configuration file or environment variable. If 'example.com' is legitimate, add it to whitelisted_domains in audit config.

**References:**
- https://owasp.org/www-community/vulnerabilities/Use_of_hard-coded_cryptographic_key

---

### 6. network_security

**File:** `tools/tests/tools/test_web_scrape_tool.py`
**Line:** 79

**Description:** Hardcoded URL found: https://example.com. Domain 'example.com' is not in whitelist.

**Code:**
```python
result = await web_scrape_fn(url="https://example.com", max_length=500)
```

**Remediation:** Move URL to configuration file or environment variable. If 'example.com' is legitimate, add it to whitelisted_domains in audit config.

**References:**
- https://owasp.org/www-community/vulnerabilities/Use_of_hard-coded_cryptographic_key

---

### 7. network_security

**File:** `tools/tests/tools/test_web_scrape_tool.py`
**Line:** 89

**Description:** Hardcoded URL found: https://example.com. Domain 'example.com' is not in whitelist.

**Code:**
```python
mock_cm, _, _ = _make_playwright_mocks(html, final_url="https://example.com")
```

**Remediation:** Move URL to configuration file or environment variable. If 'example.com' is legitimate, add it to whitelisted_domains in audit config.

**References:**
- https://owasp.org/www-community/vulnerabilities/Use_of_hard-coded_cryptographic_key

---

### 8. network_security

**File:** `tools/tests/tools/test_web_scrape_tool.py`
**Line:** 93

**Description:** Hardcoded URL found: https://example.com. Domain 'example.com' is not in whitelist.

**Code:**
```python
result = await web_scrape_fn(url="https://example.com", max_length=600000)
```

**Remediation:** Move URL to configuration file or environment variable. If 'example.com' is legitimate, add it to whitelisted_domains in audit config.

**References:**
- https://owasp.org/www-community/vulnerabilities/Use_of_hard-coded_cryptographic_key

---

### 9. network_security

**File:** `tools/tests/tools/test_web_scrape_tool.py`
**Line:** 103

**Description:** Hardcoded URL found: https://example.com. Domain 'example.com' is not in whitelist.

**Code:**
```python
mock_cm, _, _ = _make_playwright_mocks(html, final_url="https://example.com")
```

**Remediation:** Move URL to configuration file or environment variable. If 'example.com' is legitimate, add it to whitelisted_domains in audit config.

**References:**
- https://owasp.org/www-community/vulnerabilities/Use_of_hard-coded_cryptographic_key

---

### 10. network_security

**File:** `tools/tests/tools/test_web_scrape_tool.py`
**Line:** 107

**Description:** Hardcoded URL found: https://example.com. Domain 'example.com' is not in whitelist.

**Code:**
```python
result = await web_scrape_fn(url="https://example.com", max_length=10000)
```

**Remediation:** Move URL to configuration file or environment variable. If 'example.com' is legitimate, add it to whitelisted_domains in audit config.

**References:**
- https://owasp.org/www-community/vulnerabilities/Use_of_hard-coded_cryptographic_key

---

### 11. network_security

**File:** `tools/tests/tools/test_web_scrape_tool.py`
**Line:** 117

**Description:** Hardcoded URL found: https://example.com. Domain 'example.com' is not in whitelist.

**Code:**
```python
mock_cm, _, _ = _make_playwright_mocks(html, final_url="https://example.com")
```

**Remediation:** Move URL to configuration file or environment variable. If 'example.com' is legitimate, add it to whitelisted_domains in audit config.

**References:**
- https://owasp.org/www-community/vulnerabilities/Use_of_hard-coded_cryptographic_key

---

### 12. network_security

**File:** `tools/tests/tools/test_web_scrape_tool.py`
**Line:** 121

**Description:** Hardcoded URL found: https://example.com. Domain 'example.com' is not in whitelist.

**Code:**
```python
result = await web_scrape_fn(url="https://example.com", include_links=True)
```

**Remediation:** Move URL to configuration file or environment variable. If 'example.com' is legitimate, add it to whitelisted_domains in audit config.

**References:**
- https://owasp.org/www-community/vulnerabilities/Use_of_hard-coded_cryptographic_key

---

### 13. network_security

**File:** `tools/tests/tools/test_web_scrape_tool.py`
**Line:** 131

**Description:** Hardcoded URL found: https://example.com. Domain 'example.com' is not in whitelist.

**Code:**
```python
mock_cm, _, _ = _make_playwright_mocks(html, final_url="https://example.com")
```

**Remediation:** Move URL to configuration file or environment variable. If 'example.com' is legitimate, add it to whitelisted_domains in audit config.

**References:**
- https://owasp.org/www-community/vulnerabilities/Use_of_hard-coded_cryptographic_key

---

### 14. network_security

**File:** `tools/tests/tools/test_web_scrape_tool.py`
**Line:** 135

**Description:** Hardcoded URL found: https://example.com. Domain 'example.com' is not in whitelist.

**Code:**
```python
result = await web_scrape_fn(url="https://example.com", selector=".content")
```

**Remediation:** Move URL to configuration file or environment variable. If 'example.com' is legitimate, add it to whitelisted_domains in audit config.

**References:**
- https://owasp.org/www-community/vulnerabilities/Use_of_hard-coded_cryptographic_key

---

### 15. network_security

**File:** `tools/tests/tools/test_web_scrape_tool.py`
**Line:** 156

**Description:** Hardcoded URL found: https://example.com/blog/post. Domain 'example.com' is not in whitelist.

**Code:**
```python
mock_cm, _, _ = _make_playwright_mocks(html, final_url="https://example.com/blog/post")
```

**Remediation:** Move URL to configuration file or environment variable. If 'example.com' is legitimate, add it to whitelisted_domains in audit config.

**References:**
- https://owasp.org/www-community/vulnerabilities/Use_of_hard-coded_cryptographic_key

---

### 16. network_security

**File:** `tools/tests/tools/test_web_scrape_tool.py`
**Line:** 160

**Description:** Hardcoded URL found: https://example.com/blog/post. Domain 'example.com' is not in whitelist.

**Code:**
```python
result = await web_scrape_fn(url="https://example.com/blog/post", include_links=True)
```

**Remediation:** Move URL to configuration file or environment variable. If 'example.com' is legitimate, add it to whitelisted_domains in audit config.

**References:**
- https://owasp.org/www-community/vulnerabilities/Use_of_hard-coded_cryptographic_key

---

### 17. network_security

**File:** `tools/tests/tools/test_web_scrape_tool.py`
**Line:** 169

**Description:** Hardcoded URL found: https://example.com/home. Domain 'example.com' is not in whitelist.

**Code:**
```python
assert hrefs["Home"] == "https://example.com/home", f"Got {hrefs['Home']}"
```

**Remediation:** Move URL to configuration file or environment variable. If 'example.com' is legitimate, add it to whitelisted_domains in audit config.

**References:**
- https://owasp.org/www-community/vulnerabilities/Use_of_hard-coded_cryptographic_key

---

### 18. network_security

**File:** `tools/tests/tools/test_web_scrape_tool.py`
**Line:** 172

**Description:** Hardcoded URL found: https://example.com/blog/page.html. Domain 'example.com' is not in whitelist.

**Code:**
```python
expected = "https://example.com/blog/page.html"
```

**Remediation:** Move URL to configuration file or environment variable. If 'example.com' is legitimate, add it to whitelisted_domains in audit config.

**References:**
- https://owasp.org/www-community/vulnerabilities/Use_of_hard-coded_cryptographic_key

---

### 19. network_security

**File:** `tools/tests/tools/test_web_scrape_tool.py`
**Line:** 188

**Description:** Hardcoded URL found: https://example.com/blog/post. Domain 'example.com' is not in whitelist.

**Code:**
```python
mock_cm, _, _ = _make_playwright_mocks(html, final_url="https://example.com/blog/post")
```

**Remediation:** Move URL to configuration file or environment variable. If 'example.com' is legitimate, add it to whitelisted_domains in audit config.

**References:**
- https://owasp.org/www-community/vulnerabilities/Use_of_hard-coded_cryptographic_key

---

### 20. network_security

**File:** `tools/tests/tools/test_web_scrape_tool.py`
**Line:** 192

**Description:** Hardcoded URL found: https://example.com/blog/post. Domain 'example.com' is not in whitelist.

**Code:**
```python
result = await web_scrape_fn(url="https://example.com/blog/post", include_links=True)
```

**Remediation:** Move URL to configuration file or environment variable. If 'example.com' is legitimate, add it to whitelisted_domains in audit config.

**References:**
- https://owasp.org/www-community/vulnerabilities/Use_of_hard-coded_cryptographic_key

---

### 21. network_security

**File:** `tools/tests/tools/test_web_scrape_tool.py`
**Line:** 200

**Description:** Hardcoded URL found: https://example.com/about. Domain 'example.com' is not in whitelist.

**Code:**
```python
assert hrefs["About"] == "https://example.com/about"
```

**Remediation:** Move URL to configuration file or environment variable. If 'example.com' is legitimate, add it to whitelisted_domains in audit config.

**References:**
- https://owasp.org/www-community/vulnerabilities/Use_of_hard-coded_cryptographic_key

---

### 22. network_security

**File:** `tools/tests/tools/test_web_scrape_tool.py`
**Line:** 201

**Description:** Hardcoded URL found: https://example.com/contact. Domain 'example.com' is not in whitelist.

**Code:**
```python
assert hrefs["Contact"] == "https://example.com/contact"
```

**Remediation:** Move URL to configuration file or environment variable. If 'example.com' is legitimate, add it to whitelisted_domains in audit config.

**References:**
- https://owasp.org/www-community/vulnerabilities/Use_of_hard-coded_cryptographic_key

---

### 23. network_security

**File:** `tools/tests/tools/test_web_scrape_tool.py`
**Line:** 211

**Description:** Hardcoded URL found: https://other.com. Domain 'other.com' is not in whitelist.

**Code:**
```python
<a href="https://other.com">Other Site</a>
```

**Remediation:** Move URL to configuration file or environment variable. If 'other.com' is legitimate, add it to whitelisted_domains in audit config.

**References:**
- https://owasp.org/www-community/vulnerabilities/Use_of_hard-coded_cryptographic_key

---

### 24. network_security

**File:** `tools/tests/tools/test_web_scrape_tool.py`
**Line:** 212

**Description:** Hardcoded URL found: https://example.com/page. Domain 'example.com' is not in whitelist.

**Code:**
```python
<a href="https://example.com/page">Internal</a>
```

**Remediation:** Move URL to configuration file or environment variable. If 'example.com' is legitimate, add it to whitelisted_domains in audit config.

**References:**
- https://owasp.org/www-community/vulnerabilities/Use_of_hard-coded_cryptographic_key

---

### 25. network_security

**File:** `tools/tests/tools/test_web_scrape_tool.py`
**Line:** 220

**Description:** Hardcoded URL found: https://example.com. Domain 'example.com' is not in whitelist.

**Code:**
```python
result = await web_scrape_fn(url="https://example.com", include_links=True)
```

**Remediation:** Move URL to configuration file or environment variable. If 'example.com' is legitimate, add it to whitelisted_domains in audit config.

**References:**
- https://owasp.org/www-community/vulnerabilities/Use_of_hard-coded_cryptographic_key

---

### 26. network_security

**File:** `tools/tests/tools/test_web_scrape_tool.py`
**Line:** 228

**Description:** Hardcoded URL found: https://other.com. Domain 'other.com' is not in whitelist.

**Code:**
```python
assert hrefs["Other Site"] == "https://other.com"
```

**Remediation:** Move URL to configuration file or environment variable. If 'other.com' is legitimate, add it to whitelisted_domains in audit config.

**References:**
- https://owasp.org/www-community/vulnerabilities/Use_of_hard-coded_cryptographic_key

---

### 27. network_security

**File:** `tools/tests/tools/test_web_scrape_tool.py`
**Line:** 229

**Description:** Hardcoded URL found: https://example.com/page. Domain 'example.com' is not in whitelist.

**Code:**
```python
assert hrefs["Internal"] == "https://example.com/page"
```

**Remediation:** Move URL to configuration file or environment variable. If 'example.com' is legitimate, add it to whitelisted_domains in audit config.

**References:**
- https://owasp.org/www-community/vulnerabilities/Use_of_hard-coded_cryptographic_key

---

### 28. network_security

**File:** `tools/tests/tools/test_web_scrape_tool.py`
**Line:** 247

**Description:** Hardcoded URL found: https://example.com/new/location. Domain 'example.com' is not in whitelist.

**Code:**
```python
final_url="https://example.com/new/location",  # Final URL after redirect
```

**Remediation:** Move URL to configuration file or environment variable. If 'example.com' is legitimate, add it to whitelisted_domains in audit config.

**References:**
- https://owasp.org/www-community/vulnerabilities/Use_of_hard-coded_cryptographic_key

---

### 29. network_security

**File:** `tools/tests/tools/test_web_scrape_tool.py`
**Line:** 252

**Description:** Hardcoded URL found: https://example.com/old/url. Domain 'example.com' is not in whitelist.

**Code:**
```python
result = await web_scrape_fn(url="https://example.com/old/url", include_links=True)
```

**Remediation:** Move URL to configuration file or environment variable. If 'example.com' is legitimate, add it to whitelisted_domains in audit config.

**References:**
- https://owasp.org/www-community/vulnerabilities/Use_of_hard-coded_cryptographic_key

---

### 30. network_security

**File:** `tools/tests/tools/test_web_scrape_tool.py`
**Line:** 260

**Description:** Hardcoded URL found: https://example.com/prev. Domain 'example.com' is not in whitelist.

**Code:**
```python
assert hrefs["Previous"] == "https://example.com/prev", (
```

**Remediation:** Move URL to configuration file or environment variable. If 'example.com' is legitimate, add it to whitelisted_domains in audit config.

**References:**
- https://owasp.org/www-community/vulnerabilities/Use_of_hard-coded_cryptographic_key

---

### 31. network_security

**File:** `tools/tests/tools/test_web_scrape_tool.py`
**Line:** 263

**Description:** Hardcoded URL found: https://example.com/new/next. Domain 'example.com' is not in whitelist.

**Code:**
```python
assert hrefs["Next"] == "https://example.com/new/next"
```

**Remediation:** Move URL to configuration file or environment variable. If 'example.com' is legitimate, add it to whitelisted_domains in audit config.

**References:**
- https://owasp.org/www-community/vulnerabilities/Use_of_hard-coded_cryptographic_key

---

### 32. network_security

**File:** `tools/tests/tools/test_web_scrape_tool.py`
**Line:** 278

**Description:** Hardcoded URL found: https://example.com/page. Domain 'example.com' is not in whitelist.

**Code:**
```python
mock_cm, _, _ = _make_playwright_mocks(html, final_url="https://example.com/page")
```

**Remediation:** Move URL to configuration file or environment variable. If 'example.com' is legitimate, add it to whitelisted_domains in audit config.

**References:**
- https://owasp.org/www-community/vulnerabilities/Use_of_hard-coded_cryptographic_key

---

### 33. network_security

**File:** `tools/tests/tools/test_web_scrape_tool.py`
**Line:** 282

**Description:** Hardcoded URL found: https://example.com/page. Domain 'example.com' is not in whitelist.

**Code:**
```python
result = await web_scrape_fn(url="https://example.com/page", include_links=True)
```

**Remediation:** Move URL to configuration file or environment variable. If 'example.com' is legitimate, add it to whitelisted_domains in audit config.

**References:**
- https://owasp.org/www-community/vulnerabilities/Use_of_hard-coded_cryptographic_key

---

### 34. network_security

**File:** `tools/tests/tools/test_web_scrape_tool.py`
**Line:** 290

**Description:** Hardcoded URL found: https://example.com/page#section1. Domain 'example.com' is not in whitelist.

**Code:**
```python
assert hrefs["Section 1"] == "https://example.com/page#section1"
```

**Remediation:** Move URL to configuration file or environment variable. If 'example.com' is legitimate, add it to whitelisted_domains in audit config.

**References:**
- https://owasp.org/www-community/vulnerabilities/Use_of_hard-coded_cryptographic_key

---

### 35. network_security

**File:** `tools/tests/tools/test_web_scrape_tool.py`
**Line:** 291

**Description:** Hardcoded URL found: https://example.com/page#section2. Domain 'example.com' is not in whitelist.

**Code:**
```python
assert hrefs["Page Section 2"] == "https://example.com/page#section2"
```

**Remediation:** Move URL to configuration file or environment variable. If 'example.com' is legitimate, add it to whitelisted_domains in audit config.

**References:**
- https://owasp.org/www-community/vulnerabilities/Use_of_hard-coded_cryptographic_key

---

### 36. network_security

**File:** `tools/tests/tools/test_web_scrape_tool.py`
**Line:** 306

**Description:** Hardcoded URL found: https://example.com/blog/post. Domain 'example.com' is not in whitelist.

**Code:**
```python
mock_cm, _, _ = _make_playwright_mocks(html, final_url="https://example.com/blog/post")
```

**Remediation:** Move URL to configuration file or environment variable. If 'example.com' is legitimate, add it to whitelisted_domains in audit config.

**References:**
- https://owasp.org/www-community/vulnerabilities/Use_of_hard-coded_cryptographic_key

---

### 37. network_security

**File:** `tools/tests/tools/test_web_scrape_tool.py`
**Line:** 310

**Description:** Hardcoded URL found: https://example.com/blog/post. Domain 'example.com' is not in whitelist.

**Code:**
```python
result = await web_scrape_fn(url="https://example.com/blog/post", include_links=True)
```

**Remediation:** Move URL to configuration file or environment variable. If 'example.com' is legitimate, add it to whitelisted_domains in audit config.

**References:**
- https://owasp.org/www-community/vulnerabilities/Use_of_hard-coded_cryptographic_key

---

### 38. network_security

**File:** `tools/tests/tools/test_web_scrape_tool.py`
**Line:** 340

**Description:** Hardcoded URL found: https://example.com. Domain 'example.com' is not in whitelist.

**Code:**
```python
result = await web_scrape_fn(url="https://example.com", include_links=True)
```

**Remediation:** Move URL to configuration file or environment variable. If 'example.com' is legitimate, add it to whitelisted_domains in audit config.

**References:**
- https://owasp.org/www-community/vulnerabilities/Use_of_hard-coded_cryptographic_key

---

### 39. network_security

**File:** `tools/src/aden_tools/credentials/llm.py`
**Line:** 16

**Description:** Hardcoded URL found: https://console.anthropic.com/settings/keys. Domain 'console.anthropic.com' is not in whitelist.

**Code:**
```python
help_url="https://console.anthropic.com/settings/keys",
```

**Remediation:** Move URL to configuration file or environment variable. If 'console.anthropic.com' is legitimate, add it to whitelisted_domains in audit config.

**References:**
- https://owasp.org/www-community/vulnerabilities/Use_of_hard-coded_cryptographic_key

---

### 40. network_security

**File:** `tools/src/aden_tools/credentials/llm.py`
**Line:** 21

**Description:** Hardcoded URL found: https://console.anthropic.com/settings/keys. Domain 'console.anthropic.com' is not in whitelist.

**Code:**
```python
1. Go to https://console.anthropic.com/settings/keys
```

**Remediation:** Move URL to configuration file or environment variable. If 'console.anthropic.com' is legitimate, add it to whitelisted_domains in audit config.

**References:**
- https://owasp.org/www-community/vulnerabilities/Use_of_hard-coded_cryptographic_key

---

### 41. network_security

**File:** `tools/src/aden_tools/credentials/llm.py`
**Line:** 41

**Description:** Hardcoded URL found: https://platform.openai.com/api-keys. Domain 'platform.openai.com' is not in whitelist.

**Code:**
```python
#     help_url="https://platform.openai.com/api-keys",
```

**Remediation:** Move URL to configuration file or environment variable. If 'platform.openai.com' is legitimate, add it to whitelisted_domains in audit config.

**References:**
- https://owasp.org/www-community/vulnerabilities/Use_of_hard-coded_cryptographic_key

---

### 42. network_security

**File:** `tools/src/aden_tools/credentials/email.py`
**Line:** 16

**Description:** Hardcoded URL found: https://resend.com/api-keys. Domain 'resend.com' is not in whitelist.

**Code:**
```python
help_url="https://resend.com/api-keys",
```

**Remediation:** Move URL to configuration file or environment variable. If 'resend.com' is legitimate, add it to whitelisted_domains in audit config.

**References:**
- https://owasp.org/www-community/vulnerabilities/Use_of_hard-coded_cryptographic_key

---

### 43. network_security

**File:** `tools/src/aden_tools/credentials/email.py`
**Line:** 21

**Description:** Hardcoded URL found: https://resend.com. Domain 'resend.com' is not in whitelist.

**Code:**
```python
1. Go to https://resend.com and create an account (or sign in)
```

**Remediation:** Move URL to configuration file or environment variable. If 'resend.com' is legitimate, add it to whitelisted_domains in audit config.

**References:**
- https://owasp.org/www-community/vulnerabilities/Use_of_hard-coded_cryptographic_key

---

### 44. network_security

**File:** `tools/src/aden_tools/credentials/search.py`
**Line:** 16

**Description:** Hardcoded URL found: https://brave.com/search/api/. Domain 'brave.com' is not in whitelist.

**Code:**
```python
help_url="https://brave.com/search/api/",
```

**Remediation:** Move URL to configuration file or environment variable. If 'brave.com' is legitimate, add it to whitelisted_domains in audit config.

**References:**
- https://owasp.org/www-community/vulnerabilities/Use_of_hard-coded_cryptographic_key

---

### 45. network_security

**File:** `tools/src/aden_tools/credentials/search.py`
**Line:** 21

**Description:** Hardcoded URL found: https://brave.com/search/api/. Domain 'brave.com' is not in whitelist.

**Code:**
```python
1. Go to https://brave.com/search/api/
```

**Remediation:** Move URL to configuration file or environment variable. If 'brave.com' is legitimate, add it to whitelisted_domains in audit config.

**References:**
- https://owasp.org/www-community/vulnerabilities/Use_of_hard-coded_cryptographic_key

---

### 46. network_security

**File:** `tools/src/aden_tools/credentials/search.py`
**Line:** 39

**Description:** Hardcoded URL found: https://console.cloud.google.com/apis/credentials. Domain 'console.cloud.google.com' is not in whitelist.

**Code:**
```python
help_url="https://console.cloud.google.com/apis/credentials",
```

**Remediation:** Move URL to configuration file or environment variable. If 'console.cloud.google.com' is legitimate, add it to whitelisted_domains in audit config.

**References:**
- https://owasp.org/www-community/vulnerabilities/Use_of_hard-coded_cryptographic_key

---

### 47. network_security

**File:** `tools/src/aden_tools/credentials/search.py`
**Line:** 44

**Description:** Hardcoded URL found: https://console.cloud.google.com/apis/credentials. Domain 'console.cloud.google.com' is not in whitelist.

**Code:**
```python
1. Go to https://console.cloud.google.com/apis/credentials
```

**Remediation:** Move URL to configuration file or environment variable. If 'console.cloud.google.com' is legitimate, add it to whitelisted_domains in audit config.

**References:**
- https://owasp.org/www-community/vulnerabilities/Use_of_hard-coded_cryptographic_key

---

### 48. network_security

**File:** `tools/src/aden_tools/credentials/search.py`
**Line:** 64

**Description:** Hardcoded URL found: https://programmablesearchengine.google.com/controlpanel/all. Domain 'programmablesearchengine.google.com' is not in whitelist.

**Code:**
```python
help_url="https://programmablesearchengine.google.com/controlpanel/all",
```

**Remediation:** Move URL to configuration file or environment variable. If 'programmablesearchengine.google.com' is legitimate, add it to whitelisted_domains in audit config.

**References:**
- https://owasp.org/www-community/vulnerabilities/Use_of_hard-coded_cryptographic_key

---

### 49. network_security

**File:** `tools/src/aden_tools/credentials/search.py`
**Line:** 69

**Description:** Hardcoded URL found: https://programmablesearchengine.google.com/controlpanel/all. Domain 'programmablesearchengine.google.com' is not in whitelist.

**Code:**
```python
1. Go to https://programmablesearchengine.google.com/controlpanel/all
```

**Remediation:** Move URL to configuration file or environment variable. If 'programmablesearchengine.google.com' is legitimate, add it to whitelisted_domains in audit config.

**References:**
- https://owasp.org/www-community/vulnerabilities/Use_of_hard-coded_cryptographic_key

---

### 50. network_security

**File:** `tools/src/aden_tools/credentials/integrations.py`
**Line:** 29

**Description:** Hardcoded URL found: https://github.com/settings/tokens. Domain 'github.com' is not in whitelist.

**Code:**
```python
help_url="https://github.com/settings/tokens",
```

**Remediation:** Move URL to configuration file or environment variable. If 'github.com' is legitimate, add it to whitelisted_domains in audit config.

**References:**
- https://owasp.org/www-community/vulnerabilities/Use_of_hard-coded_cryptographic_key

---

### 51. network_security

**File:** `tools/src/aden_tools/credentials/integrations.py`
**Line:** 69

**Description:** Hardcoded URL found: https://developers.hubspot.com/docs/api/private-apps. Domain 'developers.hubspot.com' is not in whitelist.

**Code:**
```python
help_url="https://developers.hubspot.com/docs/api/private-apps",
```

**Remediation:** Move URL to configuration file or environment variable. If 'developers.hubspot.com' is legitimate, add it to whitelisted_domains in audit config.

**References:**
- https://owasp.org/www-community/vulnerabilities/Use_of_hard-coded_cryptographic_key

---

### 52. network_security

**File:** `tools/src/aden_tools/tools/web_search_tool/web_search_tool.py`
**Line:** 41

**Description:** httpx HTTP request without timeout parameter. This can lead to hanging requests and resource exhaustion.

**Code:**
```python
response = httpx.get(
```

**Remediation:** Add timeout parameter to httpx calls: timeout=30.0

**References:**
- https://docs.python-requests.org/en/latest/user/advanced/#timeouts

---

### 53. network_security

**File:** `tools/src/aden_tools/tools/web_search_tool/web_search_tool.py`
**Line:** 96

**Description:** httpx HTTP request without timeout parameter. This can lead to hanging requests and resource exhaustion.

**Code:**
```python
response = httpx.get(
```

**Remediation:** Add timeout parameter to httpx calls: timeout=30.0

**References:**
- https://docs.python-requests.org/en/latest/user/advanced/#timeouts

---

### 54. network_security

**File:** `tools/src/aden_tools/tools/hubspot_tool/hubspot_tool.py`
**Line:** 8

**Description:** Hardcoded URL found: https://developers.hubspot.com/docs/api/crm. Domain 'developers.hubspot.com' is not in whitelist.

**Code:**
```python
API Reference: https://developers.hubspot.com/docs/api/crm
```

**Remediation:** Move URL to configuration file or environment variable. If 'developers.hubspot.com' is legitimate, add it to whitelisted_domains in audit config.

**References:**
- https://owasp.org/www-community/vulnerabilities/Use_of_hard-coded_cryptographic_key

---

### 55. network_security

**File:** `tools/src/aden_tools/tools/github_tool/github_tool.py`
**Line:** 8

**Description:** Hardcoded URL found: https://docs.github.com/en/rest. Domain 'docs.github.com' is not in whitelist.

**Code:**
```python
API Reference: https://docs.github.com/en/rest
```

**Remediation:** Move URL to configuration file or environment variable. If 'docs.github.com' is legitimate, add it to whitelisted_domains in audit config.

**References:**
- https://owasp.org/www-community/vulnerabilities/Use_of_hard-coded_cryptographic_key

---

### 56. network_security

**File:** `tools/src/aden_tools/tools/github_tool/github_tool.py`
**Line:** 517

**Description:** Hardcoded URL found: https://github.com/settings/tokens. Domain 'github.com' is not in whitelist.

**Code:**
```python
"Get a token at https://github.com/settings/tokens"
```

**Remediation:** Move URL to configuration file or environment variable. If 'github.com' is legitimate, add it to whitelisted_domains in audit config.

**References:**
- https://owasp.org/www-community/vulnerabilities/Use_of_hard-coded_cryptographic_key

---

### 57. network_security

**File:** `tools/src/aden_tools/tools/email_tool/email_tool.py`
**Line:** 135

**Description:** Hardcoded URL found: https://resend.com/api-keys. Domain 'resend.com' is not in whitelist.

**Code:**
```python
"Get a key at https://resend.com/api-keys",
```

**Remediation:** Move URL to configuration file or environment variable. If 'resend.com' is legitimate, add it to whitelisted_domains in audit config.

**References:**
- https://owasp.org/www-community/vulnerabilities/Use_of_hard-coded_cryptographic_key

---

### 58. network_security

**File:** `core/tests/test_litellm_provider.py`
**Line:** 51

**Description:** Hardcoded URL found: https://my-proxy.com/v1. Domain 'my-proxy.com' is not in whitelist.

**Code:**
```python
model="gpt-4o-mini", api_key="my-key", api_base="https://my-proxy.com/v1"
```

**Remediation:** Move URL to configuration file or environment variable. If 'my-proxy.com' is legitimate, add it to whitelisted_domains in audit config.

**References:**
- https://owasp.org/www-community/vulnerabilities/Use_of_hard-coded_cryptographic_key

---

### 59. network_security

**File:** `core/tests/test_litellm_provider.py`
**Line:** 53

**Description:** Hardcoded URL found: https://my-proxy.com/v1. Domain 'my-proxy.com' is not in whitelist.

**Code:**
```python
assert provider.api_base == "https://my-proxy.com/v1"
```

**Remediation:** Move URL to configuration file or environment variable. If 'my-proxy.com' is legitimate, add it to whitelisted_domains in audit config.

**References:**
- https://owasp.org/www-community/vulnerabilities/Use_of_hard-coded_cryptographic_key

---

### 60. network_security

**File:** `core/tests/test_event_type_extension.py`
**Line:** 261

**Description:** Hardcoded URL found: https://example.com. Domain 'example.com' is not in whitelist.

**Code:**
```python
CustomCitationEvent(source_url="https://example.com", quote="hi"),
```

**Remediation:** Move URL to configuration file or environment variable. If 'example.com' is legitimate, add it to whitelisted_domains in audit config.

**References:**
- https://owasp.org/www-community/vulnerabilities/Use_of_hard-coded_cryptographic_key

---

### 61. network_security

**File:** `core/examples/mcp_integration_example.py`
**Line:** 63

**Description:** Hardcoded URL found: http://localhost:4001. Domain 'localhost' is not in whitelist.

**Code:**
```python
url="http://localhost:4001",
```

**Remediation:** Move URL to configuration file or environment variable. If 'localhost' is legitimate, add it to whitelisted_domains in audit config.

**References:**
- https://owasp.org/www-community/vulnerabilities/Use_of_hard-coded_cryptographic_key

---

### 62. network_security

**File:** `core/demos/handoff_demo.py`
**Line:** 15

**Description:** Hardcoded URL found: http://localhost:8766. Domain 'localhost' is not in whitelist.

**Code:**
```python
Then open http://localhost:8766 in your browser.
```

**Remediation:** Move URL to configuration file or environment variable. If 'localhost' is legitimate, add it to whitelisted_domains in audit config.

**References:**
- https://owasp.org/www-community/vulnerabilities/Use_of_hard-coded_cryptographic_key

---

### 63. network_security

**File:** `core/demos/handoff_demo.py`
**Line:** 924

**Description:** Hardcoded URL found: http://localhost:{port}. Domain 'localhost' is not in whitelist.

**Code:**
```python
logger.info(f"Handoff demo at http://localhost:{port}")
```

**Remediation:** Move URL to configuration file or environment variable. If 'localhost' is legitimate, add it to whitelisted_domains in audit config.

**References:**
- https://owasp.org/www-community/vulnerabilities/Use_of_hard-coded_cryptographic_key

---

### 64. network_security

**File:** `core/demos/handoff_demo.py`
**Line:** 100

**Description:** httpx HTTP request without timeout parameter. This can lead to hanging requests and resource exhaustion.

**Code:**
```python
resp = httpx.get(
```

**Remediation:** Add timeout parameter to httpx calls: timeout=30.0

**References:**
- https://docs.python-requests.org/en/latest/user/advanced/#timeouts

---

### 65. network_security

**File:** `core/demos/github_outreach_demo.py`
**Line:** 27

**Description:** Hardcoded URL found: http://localhost:8768. Domain 'localhost' is not in whitelist.

**Code:**
```python
Then open http://localhost:8768 in your browser.
```

**Remediation:** Move URL to configuration file or environment variable. If 'localhost' is legitimate, add it to whitelisted_domains in audit config.

**References:**
- https://owasp.org/www-community/vulnerabilities/Use_of_hard-coded_cryptographic_key

---

### 66. network_security

**File:** `core/demos/github_outreach_demo.py`
**Line:** 370

**Description:** Hardcoded URL found: https://github.com/anthropics/claude-code)\n. Domain 'github.com' is not in whitelist.

**Code:**
```python
"(e.g., https://github.com/anthropics/claude-code)\n"
```

**Remediation:** Move URL to configuration file or environment variable. If 'github.com' is legitimate, add it to whitelisted_domains in audit config.

**References:**
- https://owasp.org/www-community/vulnerabilities/Use_of_hard-coded_cryptographic_key

---

### 67. network_security

**File:** `core/demos/github_outreach_demo.py`
**Line:** 372

**Description:** Hardcoded URL found: https://github.com/our-org/our-project)\n. Domain 'github.com' is not in whitelist.

**Code:**
```python
"(e.g., https://github.com/our-org/our-project)\n"
```

**Remediation:** Move URL to configuration file or environment variable. If 'github.com' is legitimate, add it to whitelisted_domains in audit config.

**References:**
- https://owasp.org/www-community/vulnerabilities/Use_of_hard-coded_cryptographic_key

---

### 68. network_security

**File:** `core/demos/github_outreach_demo.py`
**Line:** 1189

**Description:** Hardcoded URL found: http://www.w3.org/2000/svg. Domain 'www.w3.org' is not in whitelist.

**Code:**
```python
<svg class="graph-svg" viewBox="0 0 340 640" xmlns="http://www.w3.org/2000/svg">
```

**Remediation:** Move URL to configuration file or environment variable. If 'www.w3.org' is legitimate, add it to whitelisted_domains in audit config.

**References:**
- https://owasp.org/www-community/vulnerabilities/Use_of_hard-coded_cryptographic_key

---

### 69. network_security

**File:** `core/demos/github_outreach_demo.py`
**Line:** 1985

**Description:** Hardcoded URL found: http://localhost:{port}. Domain 'localhost' is not in whitelist.

**Code:**
```python
logger.info(f"GitHub Outreach Pipeline demo running at http://localhost:{port}")
```

**Remediation:** Move URL to configuration file or environment variable. If 'localhost' is legitimate, add it to whitelisted_domains in audit config.

**References:**
- https://owasp.org/www-community/vulnerabilities/Use_of_hard-coded_cryptographic_key

---

### 70. network_security

**File:** `core/demos/github_outreach_demo.py`
**Line:** 797

**Description:** httpx HTTP request without timeout parameter. This can lead to hanging requests and resource exhaustion.

**Code:**
```python
resp = httpx.post(
```

**Remediation:** Add timeout parameter to httpx calls: timeout=30.0

**References:**
- https://docs.python-requests.org/en/latest/user/advanced/#timeouts

---

### 71. network_security

**File:** `core/demos/event_loop_wss_demo.py`
**Line:** 12

**Description:** Hardcoded URL found: http://localhost:8765. Domain 'localhost' is not in whitelist.

**Code:**
```python
Then open http://localhost:8765 in your browser.
```

**Remediation:** Move URL to configuration file or environment variable. If 'localhost' is legitimate, add it to whitelisted_domains in audit config.

**References:**
- https://owasp.org/www-community/vulnerabilities/Use_of_hard-coded_cryptographic_key

---

### 72. network_security

**File:** `core/demos/event_loop_wss_demo.py`
**Line:** 734

**Description:** Hardcoded URL found: http://localhost:{port}. Domain 'localhost' is not in whitelist.

**Code:**
```python
logger.info(f"Demo running at http://localhost:{port}")
```

**Remediation:** Move URL to configuration file or environment variable. If 'localhost' is legitimate, add it to whitelisted_domains in audit config.

**References:**
- https://owasp.org/www-community/vulnerabilities/Use_of_hard-coded_cryptographic_key

---

### 73. network_security

**File:** `core/demos/org_demo.py`
**Line:** 17

**Description:** Hardcoded URL found: http://localhost:8767. Domain 'localhost' is not in whitelist.

**Code:**
```python
Then open http://localhost:8767 in your browser.
```

**Remediation:** Move URL to configuration file or environment variable. If 'localhost' is legitimate, add it to whitelisted_domains in audit config.

**References:**
- https://owasp.org/www-community/vulnerabilities/Use_of_hard-coded_cryptographic_key

---

### 74. network_security

**File:** `core/demos/org_demo.py`
**Line:** 797

**Description:** Hardcoded URL found: http://www.w3.org/2000/svg. Domain 'www.w3.org' is not in whitelist.

**Code:**
```python
<svg class="graph-svg" viewBox="0 0 440 240" xmlns="http://www.w3.org/2000/svg">
```

**Remediation:** Move URL to configuration file or environment variable. If 'www.w3.org' is legitimate, add it to whitelisted_domains in audit config.

**References:**
- https://owasp.org/www-community/vulnerabilities/Use_of_hard-coded_cryptographic_key

---

### 75. network_security

**File:** `core/demos/org_demo.py`
**Line:** 1370

**Description:** Hardcoded URL found: http://localhost:{port}. Domain 'localhost' is not in whitelist.

**Code:**
```python
logger.info(f"Org demo running at http://localhost:{port}")
```

**Remediation:** Move URL to configuration file or environment variable. If 'localhost' is legitimate, add it to whitelisted_domains in audit config.

**References:**
- https://owasp.org/www-community/vulnerabilities/Use_of_hard-coded_cryptographic_key

---

### 76. network_security

**File:** `core/framework/llm/litellm.py`
**Line:** 7

**Description:** Hardcoded URL found: https://docs.litellm.ai/docs/providers. Domain 'docs.litellm.ai' is not in whitelist.

**Code:**
```python
See: https://docs.litellm.ai/docs/providers
```

**Remediation:** Move URL to configuration file or environment variable. If 'docs.litellm.ai' is legitimate, add it to whitelisted_domains in audit config.

**References:**
- https://owasp.org/www-community/vulnerabilities/Use_of_hard-coded_cryptographic_key

---

### 77. network_security

**File:** `core/framework/llm/litellm.py`
**Line:** 120

**Description:** Hardcoded URL found: https://my-proxy.com/v1. Domain 'my-proxy.com' is not in whitelist.

**Code:**
```python
api_base="https://my-proxy.com/v1"
```

**Remediation:** Move URL to configuration file or environment variable. If 'my-proxy.com' is legitimate, add it to whitelisted_domains in audit config.

**References:**
- https://owasp.org/www-community/vulnerabilities/Use_of_hard-coded_cryptographic_key

---

### 78. network_security

**File:** `core/framework/runner/runner.py`
**Line:** 535

**Description:** Hardcoded URL found: http://localhost:4001. Domain 'localhost' is not in whitelist.

**Code:**
```python
url="http://localhost:4001"
```

**Remediation:** Move URL to configuration file or environment variable. If 'localhost' is legitimate, add it to whitelisted_domains in audit config.

**References:**
- https://owasp.org/www-community/vulnerabilities/Use_of_hard-coded_cryptographic_key

---

### 79. network_security

**File:** `core/framework/mcp/agent_builder_server.py`
**Line:** 1915

**Description:** Hardcoded URL found: http://localhost:4001. Domain 'localhost' is not in whitelist.

**Code:**
```python
url="http://localhost:4001"
```

**Remediation:** Move URL to configuration file or environment variable. If 'localhost' is legitimate, add it to whitelisted_domains in audit config.

**References:**
- https://owasp.org/www-community/vulnerabilities/Use_of_hard-coded_cryptographic_key

---

### 80. network_security

**File:** `core/framework/credentials/store.py`
**Line:** 633

**Description:** Hardcoded URL found: https://api.adenhq.com). Domain 'api.adenhq.com)' is not in whitelist.

**Code:**
```python
base_url: Aden server URL (default: https://api.adenhq.com)
```

**Remediation:** Move URL to configuration file or environment variable. If 'api.adenhq.com)' is legitimate, add it to whitelisted_domains in audit config.

**References:**
- https://owasp.org/www-community/vulnerabilities/Use_of_hard-coded_cryptographic_key

---

### 81. network_security

**File:** `core/framework/credentials/tests/test_credential_store.py`
**Line:** 690

**Description:** Hardcoded URL found: https://example.com/token. Domain 'example.com' is not in whitelist.

**Code:**
```python
token_url="https://example.com/token", client_id="id", client_secret="secret"
```

**Remediation:** Move URL to configuration file or environment variable. If 'example.com' is legitimate, add it to whitelisted_domains in audit config.

**References:**
- https://owasp.org/www-community/vulnerabilities/Use_of_hard-coded_cryptographic_key

---

### 82. network_security

**File:** `core/framework/credentials/tests/test_credential_store.py`
**Line:** 692

**Description:** Hardcoded URL found: https://example.com/token. Domain 'example.com' is not in whitelist.

**Code:**
```python
assert config.token_url == "https://example.com/token"
```

**Remediation:** Move URL to configuration file or environment variable. If 'example.com' is legitimate, add it to whitelisted_domains in audit config.

**References:**
- https://owasp.org/www-community/vulnerabilities/Use_of_hard-coded_cryptographic_key

---

### 83. network_security

**File:** `core/framework/credentials/tests/test_credential_store.py`
**Line:** 701

**Description:** Hardcoded URL found: https://example.com/token. Domain 'example.com' is not in whitelist.

**Code:**
```python
token_url="https://example.com/token",
```

**Remediation:** Move URL to configuration file or environment variable. If 'example.com' is legitimate, add it to whitelisted_domains in audit config.

**References:**
- https://owasp.org/www-community/vulnerabilities/Use_of_hard-coded_cryptographic_key

---

### 84. network_security

**File:** `core/framework/credentials/oauth2/base_provider.py`
**Line:** 44

**Description:** Hardcoded URL found: https://github.com/login/oauth/access_token. Domain 'github.com' is not in whitelist.

**Code:**
```python
token_url="https://github.com/login/oauth/access_token",
```

**Remediation:** Move URL to configuration file or environment variable. If 'github.com' is legitimate, add it to whitelisted_domains in audit config.

**References:**
- https://owasp.org/www-community/vulnerabilities/Use_of_hard-coded_cryptographic_key

---

### 85. network_security

**File:** `core/framework/credentials/oauth2/base_provider.py`
**Line:** 45

**Description:** Hardcoded URL found: https://github.com/login/oauth/authorize. Domain 'github.com' is not in whitelist.

**Code:**
```python
authorization_url="https://github.com/login/oauth/authorize",
```

**Remediation:** Move URL to configuration file or environment variable. If 'github.com' is legitimate, add it to whitelisted_domains in audit config.

**References:**
- https://owasp.org/www-community/vulnerabilities/Use_of_hard-coded_cryptographic_key

---

### 86. network_security

**File:** `core/framework/credentials/oauth2/base_provider.py`
**Line:** 58

**Description:** Hardcoded URL found: https://oauth2.example.com/token. Domain 'oauth2.example.com' is not in whitelist.

**Code:**
```python
token_url="https://oauth2.example.com/token",
```

**Remediation:** Move URL to configuration file or environment variable. If 'oauth2.example.com' is legitimate, add it to whitelisted_domains in audit config.

**References:**
- https://owasp.org/www-community/vulnerabilities/Use_of_hard-coded_cryptographic_key

---

### 87. network_security

**File:** `core/framework/credentials/oauth2/provider.py`
**Line:** 130

**Description:** Hardcoded URL found: https://github.com/login/oauth/access_token. Domain 'github.com' is not in whitelist.

**Code:**
```python
token_url="https://github.com/login/oauth/access_token",
```

**Remediation:** Move URL to configuration file or environment variable. If 'github.com' is legitimate, add it to whitelisted_domains in audit config.

**References:**
- https://owasp.org/www-community/vulnerabilities/Use_of_hard-coded_cryptographic_key

---

### 88. network_security

**File:** `core/framework/credentials/oauth2/provider.py`
**Line:** 131

**Description:** Hardcoded URL found: https://github.com/login/oauth/authorize. Domain 'github.com' is not in whitelist.

**Code:**
```python
authorization_url="https://github.com/login/oauth/authorize",
```

**Remediation:** Move URL to configuration file or environment variable. If 'github.com' is legitimate, add it to whitelisted_domains in audit config.

**References:**
- https://owasp.org/www-community/vulnerabilities/Use_of_hard-coded_cryptographic_key

---

### 89. network_security

**File:** `core/framework/credentials/oauth2/__init__.py`
**Line:** 15

**Description:** Hardcoded URL found: https://oauth2.example.com/token. Domain 'oauth2.example.com' is not in whitelist.

**Code:**
```python
token_url="https://oauth2.example.com/token",
```

**Remediation:** Move URL to configuration file or environment variable. If 'oauth2.example.com' is legitimate, add it to whitelisted_domains in audit config.

**References:**
- https://owasp.org/www-community/vulnerabilities/Use_of_hard-coded_cryptographic_key

---

### 90. network_security

**File:** `core/framework/credentials/oauth2/hubspot_provider.py`
**Line:** 19

**Description:** Hardcoded URL found: https://developers.hubspot.com/docs/api/oauth-quickstart-guide. Domain 'developers.hubspot.com' is not in whitelist.

**Code:**
```python
See: https://developers.hubspot.com/docs/api/oauth-quickstart-guide
```

**Remediation:** Move URL to configuration file or environment variable. If 'developers.hubspot.com' is legitimate, add it to whitelisted_domains in audit config.

**References:**
- https://owasp.org/www-community/vulnerabilities/Use_of_hard-coded_cryptographic_key

---

### 91. network_security

**File:** `core/framework/credentials/oauth2/hubspot_provider.py`
**Line:** 35

**Description:** Hardcoded URL found: https://app.hubspot.com/oauth/authorize. Domain 'app.hubspot.com' is not in whitelist.

**Code:**
```python
HUBSPOT_AUTHORIZATION_URL = "https://app.hubspot.com/oauth/authorize"
```

**Remediation:** Move URL to configuration file or environment variable. If 'app.hubspot.com' is legitimate, add it to whitelisted_domains in audit config.

**References:**
- https://owasp.org/www-community/vulnerabilities/Use_of_hard-coded_cryptographic_key

---

### 92. network_security

**File:** `core/framework/credentials/vault/hashicorp.py`
**Line:** 46

**Description:** Hardcoded URL found: https://vault.example.com:8200. Domain 'vault.example.com' is not in whitelist.

**Code:**
```python
url="https://vault.example.com:8200",
```

**Remediation:** Move URL to configuration file or environment variable. If 'vault.example.com' is legitimate, add it to whitelisted_domains in audit config.

**References:**
- https://owasp.org/www-community/vulnerabilities/Use_of_hard-coded_cryptographic_key

---

### 93. network_security

**File:** `core/framework/credentials/vault/hashicorp.py`
**Line:** 85

**Description:** Hardcoded URL found: https://vault.example.com:8200). Domain 'vault.example.com' is not in whitelist.

**Code:**
```python
url: Vault server URL (e.g., https://vault.example.com:8200)
```

**Remediation:** Move URL to configuration file or environment variable. If 'vault.example.com' is legitimate, add it to whitelisted_domains in audit config.

**References:**
- https://owasp.org/www-community/vulnerabilities/Use_of_hard-coded_cryptographic_key

---

### 94. network_security

**File:** `core/framework/credentials/vault/__init__.py`
**Line:** 13

**Description:** Hardcoded URL found: https://vault.example.com:8200. Domain 'vault.example.com' is not in whitelist.

**Code:**
```python
url="https://vault.example.com:8200",
```

**Remediation:** Move URL to configuration file or environment variable. If 'vault.example.com' is legitimate, add it to whitelisted_domains in audit config.

**References:**
- https://owasp.org/www-community/vulnerabilities/Use_of_hard-coded_cryptographic_key

---

### 95. network_security

**File:** `core/framework/credentials/aden/tests/test_aden_sync.py`
**Line:** 43

**Description:** Hardcoded URL found: https://api.test-aden.com. Domain 'api.test-aden.com' is not in whitelist.

**Code:**
```python
base_url="https://api.test-aden.com",
```

**Remediation:** Move URL to configuration file or environment variable. If 'api.test-aden.com' is legitimate, add it to whitelisted_domains in audit config.

**References:**
- https://owasp.org/www-community/vulnerabilities/Use_of_hard-coded_cryptographic_key

---

### 96. network_security

**File:** `core/framework/credentials/aden/tests/test_aden_sync.py`
**Line:** 249

**Description:** Hardcoded URL found: https://aden.com/reauth. Domain 'aden.com' is not in whitelist.

**Code:**
```python
reauthorization_url="https://aden.com/reauth",
```

**Remediation:** Move URL to configuration file or environment variable. If 'aden.com' is legitimate, add it to whitelisted_domains in audit config.

**References:**
- https://owasp.org/www-community/vulnerabilities/Use_of_hard-coded_cryptographic_key

---

### 97. network_security

**File:** `security_audit/checks/credentials.py`
**Line:** 76

**Description:** Hardcoded URL found: https://owasp.org/www-community/vulnerabilities/Use_of_hard-coded_cryptographic_key. Domain 'owasp.org' is not in whitelist.

**Code:**
```python
references=["https://owasp.org/www-community/vulnerabilities/Use_of_hard-coded_cryptographic_key"],
```

**Remediation:** Move URL to configuration file or environment variable. If 'owasp.org' is legitimate, add it to whitelisted_domains in audit config.

**References:**
- https://owasp.org/www-community/vulnerabilities/Use_of_hard-coded_cryptographic_key

---

### 98. network_security

**File:** `security_audit/checks/credentials.py`
**Line:** 124

**Description:** Hardcoded URL found: https://owasp.org/www-community/vulnerabilities/Insecure_Storage. Domain 'owasp.org' is not in whitelist.

**Code:**
```python
references=["https://owasp.org/www-community/vulnerabilities/Insecure_Storage"],
```

**Remediation:** Move URL to configuration file or environment variable. If 'owasp.org' is legitimate, add it to whitelisted_domains in audit config.

**References:**
- https://owasp.org/www-community/vulnerabilities/Use_of_hard-coded_cryptographic_key

---

### 99. network_security

**File:** `security_audit/checks/filesystem.py`
**Line:** 96

**Description:** Hardcoded URL found: https://owasp.org/www-community/attacks/Path_Traversal. Domain 'owasp.org' is not in whitelist.

**Code:**
```python
references=["https://owasp.org/www-community/attacks/Path_Traversal"],
```

**Remediation:** Move URL to configuration file or environment variable. If 'owasp.org' is legitimate, add it to whitelisted_domains in audit config.

**References:**
- https://owasp.org/www-community/vulnerabilities/Use_of_hard-coded_cryptographic_key

---

### 100. network_security

**File:** `security_audit/checks/filesystem.py`
**Line:** 120

**Description:** Hardcoded URL found: https://owasp.org/www-community/vulnerabilities/Insecure_File_Permissions. Domain 'owasp.org' is not in whitelist.

**Code:**
```python
references=["https://owasp.org/www-community/vulnerabilities/Insecure_File_Permissions"],
```

**Remediation:** Move URL to configuration file or environment variable. If 'owasp.org' is legitimate, add it to whitelisted_domains in audit config.

**References:**
- https://owasp.org/www-community/vulnerabilities/Use_of_hard-coded_cryptographic_key

---

### 101. network_security

**File:** `security_audit/checks/filesystem.py`
**Line:** 155

**Description:** Hardcoded URL found: https://owasp.org/www-community/attacks/Path_Traversal. Domain 'owasp.org' is not in whitelist.

**Code:**
```python
references=["https://owasp.org/www-community/attacks/Path_Traversal"],
```

**Remediation:** Move URL to configuration file or environment variable. If 'owasp.org' is legitimate, add it to whitelisted_domains in audit config.

**References:**
- https://owasp.org/www-community/vulnerabilities/Use_of_hard-coded_cryptographic_key

---

### 102. network_security

**File:** `security_audit/checks/network.py`
**Line:** 77

**Description:** Hardcoded URL found: https://owasp.org/www-community/vulnerabilities/Use_of_hard-coded_cryptographic_key. Domain 'owasp.org' is not in whitelist.

**Code:**
```python
references=["https://owasp.org/www-community/vulnerabilities/Use_of_hard-coded_cryptographic_key"],
```

**Remediation:** Move URL to configuration file or environment variable. If 'owasp.org' is legitimate, add it to whitelisted_domains in audit config.

**References:**
- https://owasp.org/www-community/vulnerabilities/Use_of_hard-coded_cryptographic_key

---

### 103. network_security

**File:** `security_audit/checks/network.py`
**Line:** 107

**Description:** Hardcoded URL found: https://owasp.org/www-community/vulnerabilities/Insecure_Transport. Domain 'owasp.org' is not in whitelist.

**Code:**
```python
references=["https://owasp.org/www-community/vulnerabilities/Insecure_Transport"],
```

**Remediation:** Move URL to configuration file or environment variable. If 'owasp.org' is legitimate, add it to whitelisted_domains in audit config.

**References:**
- https://owasp.org/www-community/vulnerabilities/Use_of_hard-coded_cryptographic_key

---

### 104. network_security

**File:** `security_audit/checks/network.py`
**Line:** 139

**Description:** Hardcoded URL found: https://docs.python-requests.org/en/latest/user/advanced/#timeouts. Domain 'docs.python-requests.org' is not in whitelist.

**Code:**
```python
references=["https://docs.python-requests.org/en/latest/user/advanced/#timeouts"],
```

**Remediation:** Move URL to configuration file or environment variable. If 'docs.python-requests.org' is legitimate, add it to whitelisted_domains in audit config.

**References:**
- https://owasp.org/www-community/vulnerabilities/Use_of_hard-coded_cryptographic_key

---

### 105. network_security

**File:** `security_audit/checks/command_execution.py`
**Line:** 97

**Description:** Hardcoded URL found: https://owasp.org/www-community/attacks/Command_Injection. Domain 'owasp.org' is not in whitelist.

**Code:**
```python
references=["https://owasp.org/www-community/attacks/Command_Injection"],
```

**Remediation:** Move URL to configuration file or environment variable. If 'owasp.org' is legitimate, add it to whitelisted_domains in audit config.

**References:**
- https://owasp.org/www-community/vulnerabilities/Use_of_hard-coded_cryptographic_key

---

### 106. network_security

**File:** `security_audit/checks/command_execution.py`
**Line:** 126

**Description:** Hardcoded URL found: https://docs.python.org/3/library/subprocess.html#subprocess.run. Domain 'docs.python.org' is not in whitelist.

**Code:**
```python
references=["https://docs.python.org/3/library/subprocess.html#subprocess.run"],
```

**Remediation:** Move URL to configuration file or environment variable. If 'docs.python.org' is legitimate, add it to whitelisted_domains in audit config.

**References:**
- https://owasp.org/www-community/vulnerabilities/Use_of_hard-coded_cryptographic_key

---

### 107. network_security

**File:** `security_audit/checks/command_execution.py`
**Line:** 150

**Description:** Hardcoded URL found: https://docs.python.org/3/library/subprocess.html#security-considerations. Domain 'docs.python.org' is not in whitelist.

**Code:**
```python
references=["https://docs.python.org/3/library/subprocess.html#security-considerations"],
```

**Remediation:** Move URL to configuration file or environment variable. If 'docs.python.org' is legitimate, add it to whitelisted_domains in audit config.

**References:**
- https://owasp.org/www-community/vulnerabilities/Use_of_hard-coded_cryptographic_key

---

### 108. network_security

**File:** `security_audit/checks/dependencies.py`
**Line:** 83

**Description:** Hardcoded URL found: https://owasp.org/www-community/vulnerabilities/Using_Components_with_Known_Vulnerabilities. Domain 'owasp.org' is not in whitelist.

**Code:**
```python
references=["https://owasp.org/www-community/vulnerabilities/Using_Components_with_Known_Vulnerabilities"],
```

**Remediation:** Move URL to configuration file or environment variable. If 'owasp.org' is legitimate, add it to whitelisted_domains in audit config.

**References:**
- https://owasp.org/www-community/vulnerabilities/Use_of_hard-coded_cryptographic_key

---

### 109. network_security

**File:** `security_audit/checks/dependencies.py`
**Line:** 109

**Description:** Hardcoded URL found: https://owasp.org/www-community/vulnerabilities/Using_Components_with_Known_Vulnerabilities. Domain 'owasp.org' is not in whitelist.

**Code:**
```python
references=["https://owasp.org/www-community/vulnerabilities/Using_Components_with_Known_Vulnerabilities"],
```

**Remediation:** Move URL to configuration file or environment variable. If 'owasp.org' is legitimate, add it to whitelisted_domains in audit config.

**References:**
- https://owasp.org/www-community/vulnerabilities/Use_of_hard-coded_cryptographic_key

---

### 110. network_security

**File:** `security_audit/checks/privacy.py`
**Line:** 114

**Description:** Hardcoded URL found: https://owasp.org/www-community/vulnerabilities/Privacy_Violation. Domain 'owasp.org' is not in whitelist.

**Code:**
```python
references=["https://owasp.org/www-community/vulnerabilities/Privacy_Violation"],
```

**Remediation:** Move URL to configuration file or environment variable. If 'owasp.org' is legitimate, add it to whitelisted_domains in audit config.

**References:**
- https://owasp.org/www-community/vulnerabilities/Use_of_hard-coded_cryptographic_key

---

### 111. filesystem_security

**File:** `security_audit/checks/filesystem.py`
**Line:** 132

**Description:** Symlink operation (os.readlink) without proper resolution. Symlinks can be exploited for path traversal.

**Code:**
```python
(r"os\.readlink", "os.readlink"),
```

**Remediation:** Use Path.resolve() or os.path.realpath() to resolve symlinks before file operations.

**References:**
- https://owasp.org/www-community/attacks/Path_Traversal

---

### 112. filesystem_security

**File:** `security_audit/checks/filesystem.py`
**Line:** 133

**Description:** Symlink operation (Path.readlink) without proper resolution. Symlinks can be exploited for path traversal.

**Code:**
```python
(r"Path\.readlink", "Path.readlink"),
```

**Remediation:** Use Path.resolve() or os.path.realpath() to resolve symlinks before file operations.

**References:**
- https://owasp.org/www-community/attacks/Path_Traversal

---

### 113. command_execution_security

**File:** `core/verify_mcp.py`
**Line:** 69

**Description:** subprocess call without timeout. This can lead to hanging processes and resource exhaustion.

**Code:**
```python
result = subprocess.run(
```

**Remediation:** Add timeout parameter: subprocess.run(..., timeout=60)

**References:**
- https://docs.python.org/3/library/subprocess.html#subprocess.run

---

### 114. command_execution_security

**File:** `core/verify_mcp.py`
**Line:** 87

**Description:** subprocess call without timeout. This can lead to hanging processes and resource exhaustion.

**Code:**
```python
subprocess.run([sys.executable, "-c", f"import {dep}"], capture_output=True, check=True)
```

**Remediation:** Add timeout parameter: subprocess.run(..., timeout=60)

**References:**
- https://docs.python.org/3/library/subprocess.html#subprocess.run

---

### 115. command_execution_security

**File:** `core/verify_mcp.py`
**Line:** 101

**Description:** subprocess call without timeout. This can lead to hanging processes and resource exhaustion.

**Code:**
```python
subprocess.run(
```

**Remediation:** Add timeout parameter: subprocess.run(..., timeout=60)

**References:**
- https://docs.python.org/3/library/subprocess.html#subprocess.run

---

### 116. command_execution_security

**File:** `core/verify_mcp.py`
**Line:** 151

**Description:** subprocess call without timeout. This can lead to hanging processes and resource exhaustion.

**Code:**
```python
subprocess.run(
```

**Remediation:** Add timeout parameter: subprocess.run(..., timeout=60)

**References:**
- https://docs.python.org/3/library/subprocess.html#subprocess.run

---

### 117. command_execution_security

**File:** `core/verify_mcp.py`
**Line:** 167

**Description:** subprocess call without timeout. This can lead to hanging processes and resource exhaustion.

**Code:**
```python
result = subprocess.run(
```

**Remediation:** Add timeout parameter: subprocess.run(..., timeout=60)

**References:**
- https://docs.python.org/3/library/subprocess.html#subprocess.run

---

### 118. command_execution_security

**File:** `core/setup_mcp.py`
**Line:** 56

**Description:** subprocess call without timeout. This can lead to hanging processes and resource exhaustion.

**Code:**
```python
subprocess.run(cmd, check=True, capture_output=True, text=True)
```

**Remediation:** Add timeout parameter: subprocess.run(..., timeout=60)

**References:**
- https://docs.python.org/3/library/subprocess.html#subprocess.run

---

### 119. command_execution_security

**File:** `core/setup_mcp.py`
**Line:** 127

**Description:** subprocess call without timeout. This can lead to hanging processes and resource exhaustion.

**Code:**
```python
subprocess.run(
```

**Remediation:** Add timeout parameter: subprocess.run(..., timeout=60)

**References:**
- https://docs.python.org/3/library/subprocess.html#subprocess.run

---

### 120. command_execution_security

**File:** `tools/src/aden_tools/credentials/browser.py`
**Line:** 39

**Description:** subprocess call without timeout. This can lead to hanging processes and resource exhaustion.

**Code:**
```python
subprocess.run(
```

**Remediation:** Add timeout parameter: subprocess.run(..., timeout=60)

**References:**
- https://docs.python.org/3/library/subprocess.html#subprocess.run

---

### 121. command_execution_security

**File:** `tools/src/aden_tools/credentials/browser.py`
**Line:** 49

**Description:** subprocess call without timeout. This can lead to hanging processes and resource exhaustion.

**Code:**
```python
subprocess.run(
```

**Remediation:** Add timeout parameter: subprocess.run(..., timeout=60)

**References:**
- https://docs.python.org/3/library/subprocess.html#subprocess.run

---

### 122. command_execution_security

**File:** `core/tests/test_cli_entry_point.py`
**Line:** 67

**Description:** subprocess call without timeout. This can lead to hanging processes and resource exhaustion.

**Code:**
```python
result = subprocess.run(
```

**Remediation:** Add timeout parameter: subprocess.run(..., timeout=60)

**References:**
- https://docs.python.org/3/library/subprocess.html#subprocess.run

---

### 123. command_execution_security

**File:** `core/tests/test_cli_entry_point.py`
**Line:** 78

**Description:** subprocess call without timeout. This can lead to hanging processes and resource exhaustion.

**Code:**
```python
result = subprocess.run(
```

**Remediation:** Add timeout parameter: subprocess.run(..., timeout=60)

**References:**
- https://docs.python.org/3/library/subprocess.html#subprocess.run

---

### 124. command_execution_security

**File:** `core/tests/test_cli_entry_point.py`
**Line:** 103

**Description:** subprocess call without timeout. This can lead to hanging processes and resource exhaustion.

**Code:**
```python
result = subprocess.run(
```

**Remediation:** Add timeout parameter: subprocess.run(..., timeout=60)

**References:**
- https://docs.python.org/3/library/subprocess.html#subprocess.run

---

### 125. command_execution_security

**File:** `core/tests/test_cli_entry_point.py`
**Line:** 114

**Description:** subprocess call without timeout. This can lead to hanging processes and resource exhaustion.

**Code:**
```python
result = subprocess.run(
```

**Remediation:** Add timeout parameter: subprocess.run(..., timeout=60)

**References:**
- https://docs.python.org/3/library/subprocess.html#subprocess.run

---

### 126. command_execution_security

**File:** `core/tests/test_cli_entry_point.py`
**Line:** 123

**Description:** subprocess call without timeout. This can lead to hanging processes and resource exhaustion.

**Code:**
```python
result = subprocess.run(
```

**Remediation:** Add timeout parameter: subprocess.run(..., timeout=60)

**References:**
- https://docs.python.org/3/library/subprocess.html#subprocess.run

---

### 127. command_execution_security

**File:** `core/framework/testing/approval_cli.py`
**Line:** 273

**Description:** subprocess call without timeout. This can lead to hanging processes and resource exhaustion.

**Code:**
```python
subprocess.run([editor, temp_path], check=True)
```

**Remediation:** Add timeout parameter: subprocess.run(..., timeout=60)

**References:**
- https://docs.python.org/3/library/subprocess.html#subprocess.run

---

### 128. command_execution_security

**File:** `security_audit/checks/command_execution.py`
**Line:** 96

**Description:** subprocess call without timeout. This can lead to hanging processes and resource exhaustion.

**Code:**
```python
remediation="Use shell=False and pass command as list: subprocess.run(['cmd', 'arg'], shell=False). If shell=True is necessary, use shlex.quote() to sanitize all arguments.",
```

**Remediation:** Add timeout parameter: subprocess.run(..., timeout=60)

**References:**
- https://docs.python.org/3/library/subprocess.html#subprocess.run

---

### 129. command_execution_security

**File:** `security_audit/checks/command_execution.py`
**Line:** 149

**Description:** subprocess call without timeout. This can lead to hanging processes and resource exhaustion.

**Code:**
```python
remediation="Replace with subprocess.run() with explicit arguments and shell=False.",
```

**Remediation:** Add timeout parameter: subprocess.run(..., timeout=60)

**References:**
- https://docs.python.org/3/library/subprocess.html#subprocess.run

---

### 130. privacy_security

**File:** `core/tests/test_concurrent_storage.py`
**Line:** 8

**Description:** Analytics collection detected. Users should be able to opt out of data collection.

**Code:**
```python
from framework.schemas.run import Run, RunMetrics, RunStatus
```

**Remediation:** Implement opt-out mechanism (environment variable or configuration). Document what data is collected and how it's used.

---

### 131. privacy_security

**File:** `core/tests/test_concurrent_storage.py`
**Line:** 21

**Description:** Analytics collection detected. Users should be able to opt out of data collection.

**Code:**
```python
metrics=RunMetrics(
```

**Remediation:** Implement opt-out mechanism (environment variable or configuration). Document what data is collected and how it's used.

---

### 132. privacy_security

**File:** `core/tests/test_run.py`
**Line:** 20

**Description:** Analytics collection detected. Users should be able to opt out of data collection.

**Code:**
```python
assert metrics.success_rate == 0.8
```

**Remediation:** Implement opt-out mechanism (environment variable or configuration). Document what data is collected and how it's used.

---

### 133. privacy_security

**File:** `core/tests/test_run.py`
**Line:** 23

**Description:** Analytics collection detected. Users should be able to opt out of data collection.

**Code:**
```python
metrics = RunMetrics(
```

**Remediation:** Implement opt-out mechanism (environment variable or configuration). Document what data is collected and how it's used.

---

### 134. privacy_security

**File:** `core/tests/test_run.py`
**Line:** 28

**Description:** Analytics collection detected. Users should be able to opt out of data collection.

**Code:**
```python
assert metrics.success_rate == 0.0
```

**Remediation:** Implement opt-out mechanism (environment variable or configuration). Document what data is collected and how it's used.

---

### 135. privacy_security

**File:** `core/tests/test_run.py`
**Line:** 92

**Description:** Analytics collection detected. Users should be able to opt out of data collection.

**Code:**
```python
assert run.metrics.successful_decisions == 1
```

**Remediation:** Implement opt-out mechanism (environment variable or configuration). Document what data is collected and how it's used.

---

### 136. privacy_security

**File:** `core/tests/test_run.py`
**Line:** 93

**Description:** Analytics collection detected. Users should be able to opt out of data collection.

**Code:**
```python
assert run.metrics.failed_decisions == 0
```

**Remediation:** Implement opt-out mechanism (environment variable or configuration). Document what data is collected and how it's used.

---

### 137. privacy_security

**File:** `core/tests/test_run.py`
**Line:** 94

**Description:** Analytics collection detected. Users should be able to opt out of data collection.

**Code:**
```python
assert run.metrics.total_tokens == 10
```

**Remediation:** Implement opt-out mechanism (environment variable or configuration). Document what data is collected and how it's used.

---

### 138. privacy_security

**File:** `core/tests/test_run.py`
**Line:** 95

**Description:** Analytics collection detected. Users should be able to opt out of data collection.

**Code:**
```python
assert run.metrics.total_latency_ms == 100
```

**Remediation:** Implement opt-out mechanism (environment variable or configuration). Document what data is collected and how it's used.

---

### 139. privacy_security

**File:** `core/tests/test_runtime.py`
**Line:** 220

**Description:** Analytics collection detected. Users should be able to opt out of data collection.

**Code:**
```python
assert metrics.total_tokens == 100
```

**Remediation:** Implement opt-out mechanism (environment variable or configuration). Document what data is collected and how it's used.

---

### 140. privacy_security

**File:** `core/tests/test_execution_quality.py`
**Line:** 2

**Description:** Telemetry collection detected. Users should be able to opt out of data collection.

**Code:**
```python
Tests for execution quality tracking.
```

**Remediation:** Implement opt-out mechanism (environment variable or configuration). Document what data is collected and how it's used.

---

### 141. privacy_security

**File:** `core/tests/test_execution_quality.py`
**Line:** 80

**Description:** Telemetry collection detected. Users should be able to opt out of data collection.

**Code:**
```python
"""Test execution quality tracking."""
```

**Remediation:** Implement opt-out mechanism (environment variable or configuration). Document what data is collected and how it's used.

---

### 142. privacy_security

**File:** `core/tests/test_execution_quality.py`
**Line:** 246

**Description:** Telemetry collection detected. Users should be able to opt out of data collection.

**Code:**
```python
"""Test tracking failures across multiple nodes."""
```

**Remediation:** Implement opt-out mechanism (environment variable or configuration). Document what data is collected and how it's used.

---

### 143. privacy_security

**File:** `core/tests/test_storage.py`
**Line:** 9

**Description:** Analytics collection detected. Users should be able to opt out of data collection.

**Code:**
```python
from framework.schemas.run import Run, RunMetrics, RunStatus
```

**Remediation:** Implement opt-out mechanism (environment variable or configuration). Document what data is collected and how it's used.

---

### 144. privacy_security

**File:** `core/tests/test_storage.py`
**Line:** 23

**Description:** Analytics collection detected. Users should be able to opt out of data collection.

**Code:**
```python
metrics = RunMetrics(
```

**Remediation:** Implement opt-out mechanism (environment variable or configuration). Document what data is collected and how it's used.

---

### 145. privacy_security

**File:** `core/tests/test_storage.py`
**Line:** 33

**Description:** Analytics collection detected. Users should be able to opt out of data collection.

**Code:**
```python
metrics=metrics,
```

**Remediation:** Implement opt-out mechanism (environment variable or configuration). Document what data is collected and how it's used.

---

### 146. privacy_security

**File:** `core/tests/test_builder.py`
**Line:** 279

**Description:** Analytics collection detected. Users should be able to opt out of data collection.

**Code:**
```python
"""Test getting performance metrics for a node."""
```

**Remediation:** Implement opt-out mechanism (environment variable or configuration). Document what data is collected and how it's used.

---

### 147. privacy_security

**File:** `core/tests/test_event_type_extension.py`
**Line:** 207

**Description:** Analytics collection detected. Users should be able to opt out of data collection.

**Code:**
```python
class CustomMetricsEvent:
```

**Remediation:** Implement opt-out mechanism (environment variable or configuration). Document what data is collected and how it's used.

---

### 148. privacy_security

**File:** `core/tests/test_event_type_extension.py`
**Line:** 210

**Description:** Analytics collection detected. Users should be able to opt out of data collection.

**Code:**
```python
type: Literal["custom_metrics"] = "custom_metrics"
```

**Remediation:** Implement opt-out mechanism (environment variable or configuration). Document what data is collected and how it's used.

---

### 149. privacy_security

**File:** `core/tests/test_event_type_extension.py`
**Line:** 230

**Description:** Analytics collection detected. Users should be able to opt out of data collection.

**Code:**
```python
e = CustomMetricsEvent(latency_ms=150.5, tokens_per_second=42.3)
```

**Remediation:** Implement opt-out mechanism (environment variable or configuration). Document what data is collected and how it's used.

---

### 150. privacy_security

**File:** `core/tests/test_event_type_extension.py`
**Line:** 231

**Description:** Analytics collection detected. Users should be able to opt out of data collection.

**Code:**
```python
assert e.type == "custom_metrics"
```

**Remediation:** Implement opt-out mechanism (environment variable or configuration). Document what data is collected and how it's used.

---

### 151. privacy_security

**File:** `core/tests/test_event_type_extension.py`
**Line:** 235

**Description:** Analytics collection detected. Users should be able to opt out of data collection.

**Code:**
```python
e = CustomMetricsEvent()
```

**Remediation:** Implement opt-out mechanism (environment variable or configuration). Document what data is collected and how it's used.

---

### 152. privacy_security

**File:** `core/tests/test_event_type_extension.py`
**Line:** 240

**Description:** Analytics collection detected. Users should be able to opt out of data collection.

**Code:**
```python
e = CustomMetricsEvent(
```

**Remediation:** Implement opt-out mechanism (environment variable or configuration). Document what data is collected and how it's used.

---

### 153. privacy_security

**File:** `core/tests/test_event_type_extension.py`
**Line:** 246

**Description:** Analytics collection detected. Users should be able to opt out of data collection.

**Code:**
```python
assert d["type"] == "custom_metrics"
```

**Remediation:** Implement opt-out mechanism (environment variable or configuration). Document what data is collected and how it's used.

---

### 154. privacy_security

**File:** `core/tests/test_event_type_extension.py`
**Line:** 251

**Description:** Analytics collection detected. Users should be able to opt out of data collection.

**Code:**
```python
e = CustomMetricsEvent(latency_ms=200.0)
```

**Remediation:** Implement opt-out mechanism (environment variable or configuration). Document what data is collected and how it's used.

---

### 155. privacy_security

**File:** `core/tests/test_event_type_extension.py`
**Line:** 253

**Description:** Analytics collection detected. Users should be able to opt out of data collection.

**Code:**
```python
assert dispatch_event(e) == "unknown:custom_metrics"
```

**Remediation:** Implement opt-out mechanism (environment variable or configuration). Document what data is collected and how it's used.

---

### 156. privacy_security

**File:** `core/tests/test_event_type_extension.py`
**Line:** 259

**Description:** Analytics collection detected. Users should be able to opt out of data collection.

**Code:**
```python
CustomMetricsEvent(latency_ms=50.0),
```

**Remediation:** Implement opt-out mechanism (environment variable or configuration). Document what data is collected and how it's used.

---

### 157. privacy_security

**File:** `core/framework/graph/executor.py`
**Line:** 52

**Description:** Analytics collection detected. Users should be able to opt out of data collection.

**Code:**
```python
# Execution quality metrics
```

**Remediation:** Implement opt-out mechanism (environment variable or configuration). Document what data is collected and how it's used.

---

### 158. privacy_security

**File:** `core/framework/graph/executor.py`
**Line:** 59

**Description:** Telemetry collection detected. Users should be able to opt out of data collection.

**Code:**
```python
# Visit tracking (for feedback/callback edges)
```

**Remediation:** Implement opt-out mechanism (environment variable or configuration). Document what data is collected and how it's used.

---

### 159. privacy_security

**File:** `core/framework/graph/executor.py`
**Line:** 512

**Description:** Analytics collection detected. Users should be able to opt out of data collection.

**Code:**
```python
# Calculate quality metrics
```

**Remediation:** Implement opt-out mechanism (environment variable or configuration). Document what data is collected and how it's used.

---

### 160. privacy_security

**File:** `core/framework/graph/executor.py`
**Line:** 553

**Description:** Analytics collection detected. Users should be able to opt out of data collection.

**Code:**
```python
# Calculate quality metrics
```

**Remediation:** Implement opt-out mechanism (environment variable or configuration). Document what data is collected and how it's used.

---

### 161. privacy_security

**File:** `core/framework/graph/executor.py`
**Line:** 661

**Description:** Analytics collection detected. Users should be able to opt out of data collection.

**Code:**
```python
# Calculate execution quality metrics
```

**Remediation:** Implement opt-out mechanism (environment variable or configuration). Document what data is collected and how it's used.

---

### 162. privacy_security

**File:** `core/framework/graph/executor.py`
**Line:** 706

**Description:** Analytics collection detected. Users should be able to opt out of data collection.

**Code:**
```python
# Calculate quality metrics even for exceptions
```

**Remediation:** Implement opt-out mechanism (environment variable or configuration). Document what data is collected and how it's used.

---

### 163. privacy_security

**File:** `core/framework/runtime/agent_runtime.py`
**Line:** 324

**Description:** Analytics collection detected. Users should be able to opt out of data collection.

**Code:**
```python
constraint violations, and metrics.
```

**Remediation:** Implement opt-out mechanism (environment variable or configuration). Document what data is collected and how it's used.

---

### 164. privacy_security

**File:** `core/framework/runtime/event_bus.py`
**Line:** 35

**Description:** Telemetry collection detected. Users should be able to opt out of data collection.

**Code:**
```python
# Goal tracking
```

**Remediation:** Implement opt-out mechanism (environment variable or configuration). Document what data is collected and how it's used.

---

### 165. privacy_security

**File:** `core/framework/runtime/event_bus.py`
**Line:** 80

**Description:** Telemetry collection detected. Users should be able to opt out of data collection.

**Code:**
```python
correlation_id: str | None = None  # For tracking related events
```

**Remediation:** Implement opt-out mechanism (environment variable or configuration). Document what data is collected and how it's used.

---

### 166. privacy_security

**File:** `core/framework/runtime/shared_state.py`
**Line:** 93

**Description:** Telemetry collection detected. Users should be able to opt out of data collection.

**Code:**
```python
# Version tracking
```

**Remediation:** Implement opt-out mechanism (environment variable or configuration). Document what data is collected and how it's used.

---

### 167. privacy_security

**File:** `core/framework/runtime/shared_state.py`
**Line:** 204

**Description:** Telemetry collection detected. Users should be able to opt out of data collection.

**Code:**
```python
# Get old value for change tracking
```

**Remediation:** Implement opt-out mechanism (environment variable or configuration). Document what data is collected and how it's used.

---

### 168. privacy_security

**File:** `core/framework/runtime/outcome_aggregator.py`
**Line:** 67

**Description:** Analytics collection detected. Users should be able to opt out of data collection.

**Code:**
```python
- Provide unified goal progress metrics
```

**Remediation:** Implement opt-out mechanism (environment variable or configuration). Document what data is collected and how it's used.

---

### 169. privacy_security

**File:** `core/framework/runtime/outcome_aggregator.py`
**Line:** 101

**Description:** Telemetry collection detected. Users should be able to opt out of data collection.

**Code:**
```python
# Criterion tracking
```

**Remediation:** Implement opt-out mechanism (environment variable or configuration). Document what data is collected and how it's used.

---

### 170. privacy_security

**File:** `core/framework/runtime/outcome_aggregator.py`
**Line:** 105

**Description:** Telemetry collection detected. Users should be able to opt out of data collection.

**Code:**
```python
# Constraint tracking
```

**Remediation:** Implement opt-out mechanism (environment variable or configuration). Document what data is collected and how it's used.

---

### 171. privacy_security

**File:** `core/framework/runtime/outcome_aggregator.py`
**Line:** 108

**Description:** Analytics collection detected. Users should be able to opt out of data collection.

**Code:**
```python
# Metrics
```

**Remediation:** Implement opt-out mechanism (environment variable or configuration). Document what data is collected and how it's used.

---

### 172. privacy_security

**File:** `core/framework/runtime/outcome_aggregator.py`
**Line:** 234

**Description:** Analytics collection detected. Users should be able to opt out of data collection.

**Code:**
```python
"metrics": {...},
```

**Remediation:** Implement opt-out mechanism (environment variable or configuration). Document what data is collected and how it's used.

---

### 173. privacy_security

**File:** `core/framework/runtime/outcome_aggregator.py`
**Line:** 243

**Description:** Analytics collection detected. Users should be able to opt out of data collection.

**Code:**
```python
"metrics": {},
```

**Remediation:** Implement opt-out mechanism (environment variable or configuration). Document what data is collected and how it's used.

---

### 174. privacy_security

**File:** `core/framework/runtime/outcome_aggregator.py`
**Line:** 284

**Description:** Analytics collection detected. Users should be able to opt out of data collection.

**Code:**
```python
# Add metrics
```

**Remediation:** Implement opt-out mechanism (environment variable or configuration). Document what data is collected and how it's used.

---

### 175. privacy_security

**File:** `core/framework/runtime/outcome_aggregator.py`
**Line:** 285

**Description:** Analytics collection detected. Users should be able to opt out of data collection.

**Code:**
```python
result["metrics"] = {
```

**Remediation:** Implement opt-out mechanism (environment variable or configuration). Document what data is collected and how it's used.

---

### 176. privacy_security

**File:** `core/framework/runtime/outcome_aggregator.py`
**Line:** 391

**Description:** Analytics collection detected. Users should be able to opt out of data collection.

**Code:**
```python
if progress < 0.3 and result["metrics"]["total_decisions"] > 10:
```

**Remediation:** Implement opt-out mechanism (environment variable or configuration). Document what data is collected and how it's used.

---

### 177. privacy_security

**File:** `core/framework/runtime/execution_stream.py`
**Line:** 5

**Description:** Telemetry collection detected. Users should be able to opt out of data collection.

**Code:**
```python
- Its own StreamRuntime for decision tracking
```

**Remediation:** Implement opt-out mechanism (environment variable or configuration). Document what data is collected and how it's used.

---

### 178. privacy_security

**File:** `core/framework/runtime/execution_stream.py`
**Line:** 74

**Description:** Telemetry collection detected. Users should be able to opt out of data collection.

**Code:**
```python
- Has its own StreamRuntime for thread-safe decision tracking
```

**Remediation:** Implement opt-out mechanism (environment variable or configuration). Document what data is collected and how it's used.

---

### 179. privacy_security

**File:** `core/framework/runtime/execution_stream.py`
**Line:** 153

**Description:** Telemetry collection detected. Users should be able to opt out of data collection.

**Code:**
```python
# Execution tracking
```

**Remediation:** Implement opt-out mechanism (environment variable or configuration). Document what data is collected and how it's used.

---

### 180. privacy_security

**File:** `core/framework/schemas/run.py`
**Line:** 5

**Description:** Analytics collection detected. Users should be able to opt out of data collection.

**Code:**
```python
summaries and metrics that Builder needs to understand what happened.
```

**Remediation:** Implement opt-out mechanism (environment variable or configuration). Document what data is collected and how it's used.

---

### 181. privacy_security

**File:** `core/framework/schemas/run.py`
**Line:** 89

**Description:** Analytics collection detected. Users should be able to opt out of data collection.

**Code:**
```python
# Metrics
```

**Remediation:** Implement opt-out mechanism (environment variable or configuration). Document what data is collected and how it's used.

---

### 182. privacy_security

**File:** `core/framework/schemas/run.py`
**Line:** 114

**Description:** Analytics collection detected. Users should be able to opt out of data collection.

**Code:**
```python
self.metrics.total_decisions += 1
```

**Remediation:** Implement opt-out mechanism (environment variable or configuration). Document what data is collected and how it's used.

---

### 183. privacy_security

**File:** `core/framework/schemas/run.py`
**Line:** 117

**Description:** Analytics collection detected. Users should be able to opt out of data collection.

**Code:**
```python
if decision.node_id not in self.metrics.nodes_executed:
```

**Remediation:** Implement opt-out mechanism (environment variable or configuration). Document what data is collected and how it's used.

---

### 184. privacy_security

**File:** `core/framework/schemas/run.py`
**Line:** 118

**Description:** Analytics collection detected. Users should be able to opt out of data collection.

**Code:**
```python
self.metrics.nodes_executed.append(decision.node_id)
```

**Remediation:** Implement opt-out mechanism (environment variable or configuration). Document what data is collected and how it's used.

---

### 185. privacy_security

**File:** `core/framework/schemas/run.py`
**Line:** 126

**Description:** Analytics collection detected. Users should be able to opt out of data collection.

**Code:**
```python
self.metrics.successful_decisions += 1
```

**Remediation:** Implement opt-out mechanism (environment variable or configuration). Document what data is collected and how it's used.

---

### 186. privacy_security

**File:** `core/framework/schemas/run.py`
**Line:** 128

**Description:** Analytics collection detected. Users should be able to opt out of data collection.

**Code:**
```python
self.metrics.failed_decisions += 1
```

**Remediation:** Implement opt-out mechanism (environment variable or configuration). Document what data is collected and how it's used.

---

### 187. privacy_security

**File:** `core/framework/schemas/run.py`
**Line:** 129

**Description:** Analytics collection detected. Users should be able to opt out of data collection.

**Code:**
```python
self.metrics.total_tokens += outcome.tokens_used
```

**Remediation:** Implement opt-out mechanism (environment variable or configuration). Document what data is collected and how it's used.

---

### 188. privacy_security

**File:** `core/framework/schemas/run.py`
**Line:** 130

**Description:** Analytics collection detected. Users should be able to opt out of data collection.

**Code:**
```python
self.metrics.total_latency_ms += outcome.latency_ms
```

**Remediation:** Implement opt-out mechanism (environment variable or configuration). Document what data is collected and how it's used.

---

### 189. privacy_security

**File:** `core/framework/schemas/run.py`
**Line:** 170

**Description:** Analytics collection detected. Users should be able to opt out of data collection.

**Code:**
```python
f"Made {self.metrics.total_decisions} decisions: "
```

**Remediation:** Implement opt-out mechanism (environment variable or configuration). Document what data is collected and how it's used.

---

### 190. privacy_security

**File:** `core/framework/schemas/run.py`
**Line:** 171

**Description:** Analytics collection detected. Users should be able to opt out of data collection.

**Code:**
```python
f"{self.metrics.successful_decisions} succeeded, "
```

**Remediation:** Implement opt-out mechanism (environment variable or configuration). Document what data is collected and how it's used.

---

### 191. privacy_security

**File:** `core/framework/schemas/run.py`
**Line:** 172

**Description:** Analytics collection detected. Users should be able to opt out of data collection.

**Code:**
```python
f"{self.metrics.failed_decisions} failed."
```

**Remediation:** Implement opt-out mechanism (environment variable or configuration). Document what data is collected and how it's used.

---

### 192. privacy_security

**File:** `core/framework/schemas/run.py`
**Line:** 253

**Description:** Analytics collection detected. Users should be able to opt out of data collection.

**Code:**
```python
decision_count=run.metrics.total_decisions,
```

**Remediation:** Implement opt-out mechanism (environment variable or configuration). Document what data is collected and how it's used.

---

### 193. privacy_security

**File:** `core/framework/schemas/run.py`
**Line:** 254

**Description:** Analytics collection detected. Users should be able to opt out of data collection.

**Code:**
```python
success_rate=run.metrics.success_rate,
```

**Remediation:** Implement opt-out mechanism (environment variable or configuration). Document what data is collected and how it's used.

---

### 194. privacy_security

**File:** `core/framework/storage/concurrent.py`
**Line:** 92

**Description:** Telemetry collection detected. Users should be able to opt out of data collection.

**Code:**
```python
self._lru_tracking: OrderedDict = OrderedDict()
```

**Remediation:** Implement opt-out mechanism (environment variable or configuration). Document what data is collected and how it's used.

---

### 195. privacy_security

**File:** `core/framework/storage/concurrent.py`
**Line:** 146

**Description:** Telemetry collection detected. Users should be able to opt out of data collection.

**Code:**
```python
# CRITICAL: Only add "run:" locks to the strong-ref LRU tracking.
```

**Remediation:** Implement opt-out mechanism (environment variable or configuration). Document what data is collected and how it's used.

---

### 196. privacy_security

**File:** `core/framework/storage/concurrent.py`
**Line:** 150

**Description:** Telemetry collection detected. Users should be able to opt out of data collection.

**Code:**
```python
if len(self._lru_tracking) >= self._max_locks:
```

**Remediation:** Implement opt-out mechanism (environment variable or configuration). Document what data is collected and how it's used.

---

### 197. privacy_security

**File:** `core/framework/storage/concurrent.py`
**Line:** 153

**Description:** Telemetry collection detected. Users should be able to opt out of data collection.

**Code:**
```python
self._lru_tracking.popitem(last=False)
```

**Remediation:** Implement opt-out mechanism (environment variable or configuration). Document what data is collected and how it's used.

---

### 198. privacy_security

**File:** `core/framework/storage/concurrent.py`
**Line:** 156

**Description:** Telemetry collection detected. Users should be able to opt out of data collection.

**Code:**
```python
self._lru_tracking[lock_key] = lock
```

**Remediation:** Implement opt-out mechanism (environment variable or configuration). Document what data is collected and how it's used.

---

### 199. privacy_security

**File:** `core/framework/storage/concurrent.py`
**Line:** 199

**Description:** Analytics collection detected. Users should be able to opt out of data collection.

**Code:**
```python
for node_id in run.metrics.nodes_executed:
```

**Remediation:** Implement opt-out mechanism (environment variable or configuration). Document what data is collected and how it's used.

---

### 200. privacy_security

**File:** `core/framework/storage/concurrent.py`
**Line:** 235

**Description:** Telemetry collection detected. Users should be able to opt out of data collection.

**Code:**
```python
if lock_key in self._lru_tracking:
```

**Remediation:** Implement opt-out mechanism (environment variable or configuration). Document what data is collected and how it's used.

---

### 201. privacy_security

**File:** `core/framework/storage/concurrent.py`
**Line:** 236

**Description:** Telemetry collection detected. Users should be able to opt out of data collection.

**Code:**
```python
self._lru_tracking.move_to_end(lock_key)
```

**Remediation:** Implement opt-out mechanism (environment variable or configuration). Document what data is collected and how it's used.

---

### 202. privacy_security

**File:** `core/framework/storage/backend.py`
**Line:** 102

**Description:** Analytics collection detected. Users should be able to opt out of data collection.

**Code:**
```python
for node_id in run.metrics.nodes_executed:
```

**Remediation:** Implement opt-out mechanism (environment variable or configuration). Document what data is collected and how it's used.

---

### 203. privacy_security

**File:** `core/framework/storage/backend.py`
**Line:** 139

**Description:** Analytics collection detected. Users should be able to opt out of data collection.

**Code:**
```python
for node_id in run.metrics.nodes_executed:
```

**Remediation:** Implement opt-out mechanism (environment variable or configuration). Document what data is collected and how it's used.

---

### 204. privacy_security

**File:** `core/framework/testing/test_result.py`
**Line:** 2

**Description:** Telemetry collection detected. Users should be able to opt out of data collection.

**Code:**
```python
Test result schemas for tracking test execution outcomes.
```

**Remediation:** Implement opt-out mechanism (environment variable or configuration). Document what data is collected and how it's used.

---

### 205. privacy_security

**File:** `core/framework/testing/debug_tool.py`
**Line:** 241

**Description:** Analytics collection detected. Users should be able to opt out of data collection.

**Code:**
```python
"execution_path": run.metrics.nodes_executed if hasattr(run, "metrics") else [],
```

**Remediation:** Implement opt-out mechanism (environment variable or configuration). Document what data is collected and how it's used.

---

### 206. privacy_security

**File:** `core/framework/testing/test_case.py`
**Line:** 2

**Description:** Telemetry collection detected. Users should be able to opt out of data collection.

**Code:**
```python
Test case schema with approval tracking.
```

**Remediation:** Implement opt-out mechanism (environment variable or configuration). Document what data is collected and how it's used.

---

### 207. privacy_security

**File:** `core/framework/testing/test_case.py`
**Line:** 67

**Description:** Telemetry collection detected. Users should be able to opt out of data collection.

**Code:**
```python
# Approval tracking (CRITICAL - tests are never used without approval)
```

**Remediation:** Implement opt-out mechanism (environment variable or configuration). Document what data is collected and how it's used.

---

### 208. privacy_security

**File:** `core/framework/testing/test_case.py`
**Line:** 78

**Description:** Telemetry collection detected. Users should be able to opt out of data collection.

**Code:**
```python
# Execution tracking
```

**Remediation:** Implement opt-out mechanism (environment variable or configuration). Document what data is collected and how it's used.

---

### 209. privacy_security

**File:** `core/framework/builder/query.py`
**Line:** 297

**Description:** Analytics collection detected. Users should be able to opt out of data collection.

**Code:**
```python
"success_rate": run1.metrics.success_rate,
```

**Remediation:** Implement opt-out mechanism (environment variable or configuration). Document what data is collected and how it's used.

---

### 210. privacy_security

**File:** `core/framework/builder/query.py`
**Line:** 303

**Description:** Analytics collection detected. Users should be able to opt out of data collection.

**Code:**
```python
"success_rate": run2.metrics.success_rate,
```

**Remediation:** Implement opt-out mechanism (environment variable or configuration). Document what data is collected and how it's used.

---

### 211. privacy_security

**File:** `core/framework/builder/query.py`
**Line:** 367

**Description:** Analytics collection detected. Users should be able to opt out of data collection.

**Code:**
```python
"""Get performance metrics for a specific node across all runs."""
```

**Remediation:** Implement opt-out mechanism (environment variable or configuration). Document what data is collected and how it's used.

---

### 212. privacy_security

**File:** `core/framework/credentials/aden/provider.py`
**Line:** 116

**Description:** Telemetry collection detected. Users should be able to opt out of data collection.

**Code:**
```python
self._report_usage = report_usage
```

**Remediation:** Implement opt-out mechanism (environment variable or configuration). Document what data is collected and how it's used.

---

### 213. privacy_security

**File:** `core/framework/credentials/aden/provider.py`
**Line:** 336

**Description:** Telemetry collection detected. Users should be able to opt out of data collection.

**Code:**
```python
if self._report_usage:
```

**Remediation:** Implement opt-out mechanism (environment variable or configuration). Document what data is collected and how it's used.

---

### 214. privacy_security

**File:** `core/framework/credentials/aden/provider.py`
**Line:** 337

**Description:** Telemetry collection detected. Users should be able to opt out of data collection.

**Code:**
```python
self._client.report_usage(
```

**Remediation:** Implement opt-out mechanism (environment variable or configuration). Document what data is collected and how it's used.

---

### 215. privacy_security

**File:** `core/framework/credentials/aden/tests/test_aden_sync.py`
**Line:** 81

**Description:** Telemetry collection detected. Users should be able to opt out of data collection.

**Code:**
```python
report_usage=False,
```

**Remediation:** Implement opt-out mechanism (environment variable or configuration). Document what data is collected and how it's used.

---

### 216. privacy_security

**File:** `security_audit/checks/network.py`
**Line:** 151

**Description:** Telemetry collection detected. Users should be able to opt out of data collection.

**Code:**
```python
(r"report_usage|report_analytics|telemetry|tracking", "Usage reporting"),
```

**Remediation:** Implement opt-out mechanism (environment variable or configuration). Document what data is collected and how it's used.

---

### 217. privacy_security

**File:** `security_audit/checks/network.py`
**Line:** 151

**Description:** Analytics collection detected. Users should be able to opt out of data collection.

**Code:**
```python
(r"report_usage|report_analytics|telemetry|tracking", "Usage reporting"),
```

**Remediation:** Implement opt-out mechanism (environment variable or configuration). Document what data is collected and how it's used.

---

### 218. privacy_security

**File:** `security_audit/checks/privacy.py`
**Line:** 26

**Description:** Telemetry collection detected. Users should be able to opt out of data collection.

**Code:**
```python
return "Checks for privacy and data collection issues including telemetry and PII exposure"
```

**Remediation:** Implement opt-out mechanism (environment variable or configuration). Document what data is collected and how it's used.

---

### 219. privacy_security

**File:** `security_audit/checks/privacy.py`
**Line:** 40

**Description:** Telemetry collection detected. Users should be able to opt out of data collection.

**Code:**
```python
findings.extend(self._check_telemetry(py_file, content))
```

**Remediation:** Implement opt-out mechanism (environment variable or configuration). Document what data is collected and how it's used.

---

### 220. privacy_security

**File:** `security_audit/checks/privacy.py`
**Line:** 45

**Description:** Telemetry collection detected. Users should be able to opt out of data collection.

**Code:**
```python
def _check_telemetry(self, file_path: Path, content: str) -> list[Finding]:
```

**Remediation:** Implement opt-out mechanism (environment variable or configuration). Document what data is collected and how it's used.

---

### 221. privacy_security

**File:** `security_audit/checks/privacy.py`
**Line:** 46

**Description:** Telemetry collection detected. Users should be able to opt out of data collection.

**Code:**
```python
"""Check for telemetry/analytics collection."""
```

**Remediation:** Implement opt-out mechanism (environment variable or configuration). Document what data is collected and how it's used.

---

### 222. privacy_security

**File:** `security_audit/checks/privacy.py`
**Line:** 46

**Description:** Analytics collection detected. Users should be able to opt out of data collection.

**Code:**
```python
"""Check for telemetry/analytics collection."""
```

**Remediation:** Implement opt-out mechanism (environment variable or configuration). Document what data is collected and how it's used.

---

### 223. dependency_security

**File:** `tools/pyproject.toml`
**Line:** 6

**Description:** Unpinned dependency version: Greater than or equal (>=). This can lead to unexpected updates and security vulnerabilities.

**Code:**
```python
requires-python = ">=3.11"
```

**Remediation:** Pin dependencies to exact versions (e.g., ==1.2.3). Use dependency lock files (uv.lock, poetry.lock) for reproducible builds.

**References:**
- https://owasp.org/www-community/vulnerabilities/Using_Components_with_Known_Vulnerabilities

---

### 224. dependency_security

**File:** `tools/pyproject.toml`
**Line:** 6

**Description:** Unpinned dependency version: Greater than (>). This can lead to unexpected updates and security vulnerabilities.

**Code:**
```python
requires-python = ">=3.11"
```

**Remediation:** Pin dependencies to exact versions (e.g., ==1.2.3). Use dependency lock files (uv.lock, poetry.lock) for reproducible builds.

**References:**
- https://owasp.org/www-community/vulnerabilities/Using_Components_with_Known_Vulnerabilities

---

### 225. dependency_security

**File:** `core/pyproject.toml`
**Line:** 6

**Description:** Unpinned dependency version: Greater than or equal (>=). This can lead to unexpected updates and security vulnerabilities.

**Code:**
```python
requires-python = ">=3.11"
```

**Remediation:** Pin dependencies to exact versions (e.g., ==1.2.3). Use dependency lock files (uv.lock, poetry.lock) for reproducible builds.

**References:**
- https://owasp.org/www-community/vulnerabilities/Using_Components_with_Known_Vulnerabilities

---

### 226. dependency_security

**File:** `core/pyproject.toml`
**Line:** 6

**Description:** Unpinned dependency version: Greater than (>). This can lead to unexpected updates and security vulnerabilities.

**Code:**
```python
requires-python = ">=3.11"
```

**Remediation:** Pin dependencies to exact versions (e.g., ==1.2.3). Use dependency lock files (uv.lock, poetry.lock) for reproducible builds.

**References:**
- https://owasp.org/www-community/vulnerabilities/Using_Components_with_Known_Vulnerabilities

---

### 227. dependency_security

**File:** `package.json`

**Description:** Unpinned dependency version: @types/node uses version range '^20.10.0'. This can lead to unexpected updates.

**Code:**
```python
"@types/node": "^20.10.0"
```

**Remediation:** Pin @types/node to exact version. Use package-lock.json for reproducible builds.

**References:**
- https://owasp.org/www-community/vulnerabilities/Using_Components_with_Known_Vulnerabilities

---

### 228. dependency_security

**File:** `package.json`

**Description:** Unpinned dependency version: typescript uses version range '^5.3.0'. This can lead to unexpected updates.

**Code:**
```python
"typescript": "^5.3.0"
```

**Remediation:** Pin typescript to exact version. Use package-lock.json for reproducible builds.

**References:**
- https://owasp.org/www-community/vulnerabilities/Using_Components_with_Known_Vulnerabilities

---
