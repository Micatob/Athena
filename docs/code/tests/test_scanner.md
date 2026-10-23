<!-- GENERATED FILE - DO NOT EDIT BY HAND.
     Regenerate: python scripts/gen_module_docs.py
     Verify:     python scripts/gen_module_docs.py --check -->

# `tests/test_scanner.py`

> tests/test_scanner.py – Unit tests for VulnerabilityScanner Covers: * rate_limiter initialisation (regression for the missing-semaphore bug) * Circuit breaker state: trips after max failures, skips further requests * ...

| Stat | Value |
|---|---|
| Source | `tests/test_scanner.py` |
| Lines | 1322 (878 non-blank) |
| SHA-256 | `f9e2624abdcddabc2e87ba8158393e0062fb4d6e1a348c793ed09bbad4777e63` |
| Classes | 28 |
| Module functions | 1 |
| Public methods | 58 |

## Athena-internal imports

- `modules.framework_config`
- `modules.vulnerability_scanner`

## Classes

### `TestScannerInit` (line 50)

VulnerabilityScanner.__init__() must set up all required attributes.

| Method | Signature | Summary |
|---|---|---|
| `test_rate_limiter_is_initialised` | `def test_rate_limiter_is_initialised(self)` | Regression test for the AttributeError caused by missing rate_limiter. |
| `test_host_failure_count_starts_empty` | `def test_host_failure_count_starts_empty(self)` |  |
| `test_max_host_failures_positive` | `def test_max_host_failures_positive(self)` |  |
| `test_scanned_endpoints_starts_empty` | `def test_scanned_endpoints_starts_empty(self)` |  |
| `test_stealth_engine_created` | `def test_stealth_engine_created(self)` |  |
| `test_progress_counters_start_at_zero` | `def test_progress_counters_start_at_zero(self)` |  |

### `TestCircuitBreaker` (line 90)

Circuit breaker must block requests after max failures and reset on success.

| Method | Signature | Summary |
|---|---|---|
| `test_circuit_breaker_blocks_after_max_failures` | `async def test_circuit_breaker_blocks_after_max_failures(self)` |  |
| `test_circuit_breaker_trips_incrementally` | `async def test_circuit_breaker_trips_incrementally(self)` | Each failed request must increment the failure counter. |
| `test_circuit_breaker_resets_on_200` | `async def test_circuit_breaker_resets_on_200(self)` |  |

### `TestSQLInjectionDetection` (line 149)

test_sql_injection_aggressive() must surface error-based SQL injection findings.

| Method | Signature | Summary |
|---|---|---|
| `test_detects_error_based_sqli` | `async def test_detects_error_based_sqli(self)` |  |
| `test_no_sqli_on_clean_response` | `async def test_no_sqli_on_clean_response(self)` |  |

### `TestXSSDetection` (line 212)

test_xss_aggressive() must detect reflected payloads.

| Method | Signature | Summary |
|---|---|---|
| `test_detects_reflected_xss` | `async def test_detects_reflected_xss(self)` |  |

### `TestSecurityHeaders` (line 253)

Missing security headers must produce a MEDIUM finding.

| Method | Signature | Summary |
|---|---|---|
| `test_missing_security_headers_reported` | `async def test_missing_security_headers_reported(self)` |  |

### `TestSensitiveInfoDisclosure` (line 281)

Sensitive strings in response body must produce a CRITICAL finding.

| Method | Signature | Summary |
|---|---|---|
| `test_db_password_in_body_detected` | `async def test_db_password_in_body_detected(self)` |  |

### `TestPathTraversalScanning` (line 308)

test_path_traversal_base() must catch /etc/passwd via traversal payloads.

| Method | Signature | Summary |
|---|---|---|
| `test_detects_passwd_via_traversal` | `async def test_detects_passwd_via_traversal(self)` |  |

### `TestScanAll` (line 337)

scan_all() must not scan the same URL twice.

| Method | Signature | Summary |
|---|---|---|
| `test_deduplication_of_duplicate_urls` | `async def test_deduplication_of_duplicate_urls(self)` |  |

### `TestScanUrlAlias` (line 379)

scan_url() is a public alias for scan_single_url().

| Method | Signature | Summary |
|---|---|---|
| `test_scan_url_returns_list` | `async def test_scan_url_returns_list(self)` |  |

### `TestExpandUrls` (line 402)

_expand_urls() must add common sensitive endpoints.

| Method | Signature | Summary |
|---|---|---|
| `test_expands_adds_admin_endpoint` | `def test_expands_adds_admin_endpoint(self)` |  |
| `test_expands_skips_malformed_urls` | `def test_expands_skips_malformed_urls(self)` |  |

### `TestScannerClose` (line 425)

close() must be idempotent.

| Method | Signature | Summary |
|---|---|---|
| `test_close_is_idempotent` | `async def test_close_is_idempotent(self)` |  |

### `TestSSTI` (line 440)

test_ssti() must detect template expression reflection.

| Method | Signature | Summary |
|---|---|---|
| `test_detects_jinja2_ssti` | `async def test_detects_jinja2_ssti(self)` |  |
| `test_no_ssti_on_clean_response` | `async def test_no_ssti_on_clean_response(self)` |  |

### `TestNoSQLInjection` (line 488)

test_nosql_injection() must check for timing-based NoSQL injection.

| Method | Signature | Summary |
|---|---|---|
| `test_no_nosql_on_normal_response` | `async def test_no_nosql_on_normal_response(self)` |  |

### `TestLDAPInjection` (line 514)

test_ldap_injection() must flag LDAP filter manipulation.

| Method | Signature | Summary |
|---|---|---|
| `test_detects_ldap_bypass_on_large_response` | `async def test_detects_ldap_bypass_on_large_response(self)` |  |
| `test_ldap_detects_welcome_in_response` | `async def test_ldap_detects_welcome_in_response(self)` |  |
| `test_no_ldap_on_small_response` | `async def test_no_ldap_on_small_response(self)` |  |

### `TestXPathInjection` (line 582)

test_xpath_injection() must detect XPath boolean bypasses.

| Method | Signature | Summary |
|---|---|---|
| `test_detects_xpath_via_dashboard` | `async def test_detects_xpath_via_dashboard(self)` |  |
| `test_no_xpath_on_normal_response` | `async def test_no_xpath_on_normal_response(self)` |  |

### `TestOpenRedirect` (line 629)

test_open_redirect() must detect redirect to external domains.

| Method | Signature | Summary |
|---|---|---|
| `test_detects_open_redirect` | `async def test_detects_open_redirect(self)` |  |
| `test_no_redirect_on_same_origin` | `async def test_no_redirect_on_same_origin(self)` |  |

### `TestCRLFInjection` (line 685)

test_crlf_injection() must detect injected response headers.

| Method | Signature | Summary |
|---|---|---|
| `test_detects_crlf_injected_header` | `async def test_detects_crlf_injected_header(self)` |  |
| `test_no_crlf_without_injected_header` | `async def test_no_crlf_without_injected_header(self)` |  |

### `TestCORSMisconfiguration` (line 733)

test_cors_misconfiguration() must flag permissive CORS policies.

| Method | Signature | Summary |
|---|---|---|
| `test_detects_permissive_cors` | `async def test_detects_permissive_cors(self)` |  |
| `test_no_cors_on_secure_policy` | `async def test_no_cors_on_secure_policy(self)` |  |
| `test_cors_with_credentials_is_critical` | `async def test_cors_with_credentials_is_critical(self)` |  |

### `TestJWTVulnerabilities` (line 803)

test_jwt_vulnerabilities() must find exposed JWT tokens.

| Method | Signature | Summary |
|---|---|---|
| `test_detects_jwt_in_authorization_header` | `async def test_detects_jwt_in_authorization_header(self)` |  |
| `test_detects_jwt_in_page_source` | `async def test_detects_jwt_in_page_source(self)` |  |
| `test_no_jwt_on_clean_response` | `async def test_no_jwt_on_clean_response(self)` |  |

### `TestCookieSecurity` (line 867)

test_cookie_security() must flag missing Secure/HttpOnly/SameSite flags.

| Method | Signature | Summary |
|---|---|---|
| `test_reports_insecure_cookie` | `async def test_reports_insecure_cookie(self)` |  |
| `test_no_report_for_secure_cookie` | `async def test_no_report_for_secure_cookie(self)` |  |
| `test_no_cookies_no_finding` | `async def test_no_cookies_no_finding(self)` |  |

### `TestGraphQLIntrospection` (line 933)

test_graphql_introspection() must detect enabled introspection.

| Method | Signature | Summary |
|---|---|---|
| `test_detects_graphql_introspection` | `async def test_detects_graphql_introspection(self)` |  |
| `test_no_introspection_when_disabled` | `async def test_no_introspection_when_disabled(self)` |  |

### `TestPrototypePollution` (line 979)

test_prototype_pollution() must detect vulnerable libraries.

| Method | Signature | Summary |
|---|---|---|
| `test_detects_vulnerable_jquery` | `async def test_detects_vulnerable_jquery(self)` |  |
| `test_no_pollution_with_modern_libraries` | `async def test_no_pollution_with_modern_libraries(self)` |  |

### `TestHostHeaderInjection` (line 1024)

test_host_header_injection() must detect reflected Host header.

| Method | Signature | Summary |
|---|---|---|
| `test_detects_host_header_reflection` | `async def test_detects_host_header_reflection(self)` |  |
| `test_no_host_header_reflection` | `async def test_no_host_header_reflection(self)` |  |

### `TestHTTPMethodFuzzing` (line 1076)

test_http_method_fuzzing() must detect dangerous methods.

| Method | Signature | Summary |
|---|---|---|
| `test_detects_put_method` | `async def test_detects_put_method(self)` |  |
| `test_all_methods_blocked` | `async def test_all_methods_blocked(self)` |  |

### `TestCachePoisoning` (line 1141)

test_cache_poisoning() must detect reflected unkeyed headers.

| Method | Signature | Summary |
|---|---|---|
| `test_detects_x_forwarded_host_reflection` | `async def test_detects_x_forwarded_host_reflection(self)` |  |
| `test_no_cache_poisoning_without_reflection` | `async def test_no_cache_poisoning_without_reflection(self)` |  |

### `TestParameterPollution` (line 1195)

test_parameter_pollution() must detect duplicate param handling.

| Method | Signature | Summary |
|---|---|---|
| `test_detects_parameter_pollution` | `async def test_detects_parameter_pollution(self)` |  |
| `test_no_parameter_pollution_without_evil` | `async def test_no_parameter_pollution_without_evil(self)` |  |
| `test_empty_params_no_finding` | `async def test_empty_params_no_finding(self)` |  |

### `TestSubdomainTakeover` (line 1253)

test_subdomain_takeover() must detect CNAME-based takeover indicators.

| Method | Signature | Summary |
|---|---|---|
| `test_no_takeover_on_normal_domain` | `async def test_no_takeover_on_normal_domain(self)` |  |
| `test_detects_cloudfront_takeover` | `async def test_detects_cloudfront_takeover(self)` |  |
| `test_detects_s3_takeover` | `async def test_detects_s3_takeover(self)` |  |

### `TestHTTPRequestSmuggling` (line 1302)

test_http_request_smuggling() must attempt raw connection tests.

| Method | Signature | Summary |
|---|---|---|
| `test_smuggling_does_not_crash` | `async def test_smuggling_does_not_crash(self)` |  |

## Module functions

| Function | Signature | Summary |
|---|---|---|
| `make_scanner` | `def make_scanner(stealth_mode: bool=False) -> VulnerabilityScanner` | Construct a VulnerabilityScanner with stealth disabled for test speed. |
