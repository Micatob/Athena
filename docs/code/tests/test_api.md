<!-- GENERATED FILE - DO NOT EDIT BY HAND.
     Regenerate: python scripts/gen_module_docs.py
     Verify:     python scripts/gen_module_docs.py --check -->

# `tests/test_api.py`

> tests/test_api.py – Integration tests for the Athena Flask REST API Covers: * GET  /health               → 200 with correct structure * POST /scan (no key)        → 401 * POST /scan (bad key)       → 401 * POST /scan ...

| Stat | Value |
|---|---|
| Source | `tests/test_api.py` |
| Lines | 408 (263 non-blank) |
| SHA-256 | `f31abb4a958e7e3148bc2365236214804187a9c04b3bd8dd9d2646344fb3b749` |
| Classes | 9 |
| Module functions | 6 |
| Public methods | 37 |

## Athena-internal imports

- `athena`

## Classes

### `TestHealthEndpoint` (line 106)

| Method | Signature | Summary |
|---|---|---|
| `test_health_returns_200` | `def test_health_returns_200(self, client, auth)` |  |
| `test_health_returns_online_status` | `def test_health_returns_online_status(self, client, auth)` |  |
| `test_health_includes_version` | `def test_health_includes_version(self, client, auth)` |  |
| `test_health_includes_safe_mode` | `def test_health_includes_safe_mode(self, client, auth)` |  |
| `test_health_includes_active_scans` | `def test_health_includes_active_scans(self, client, auth)` |  |
| `test_health_no_auth_required` | `def test_health_no_auth_required(self, client, no_auth)` | Health endpoint is public (no API key needed). |

### `TestMetricsEndpoint` (line 140)

| Method | Signature | Summary |
|---|---|---|
| `test_metrics_returns_200` | `def test_metrics_returns_200(self, client)` |  |
| `test_metrics_content_type_prometheus` | `def test_metrics_content_type_prometheus(self, client)` |  |
| `test_metrics_contains_athena_counter` | `def test_metrics_contains_athena_counter(self, client)` |  |

### `TestScanAuthentication` (line 161)

| Method | Signature | Summary |
|---|---|---|
| `test_scan_without_api_key_returns_401` | `def test_scan_without_api_key_returns_401(self, client, no_auth)` |  |
| `test_scan_with_wrong_api_key_returns_401` | `def test_scan_with_wrong_api_key_returns_401(self, client, bad_auth)` |  |
| `test_scan_401_body_has_error_key` | `def test_scan_401_body_has_error_key(self, client, no_auth)` |  |

### `TestScanRequestValidation` (line 185)

| Method | Signature | Summary |
|---|---|---|
| `test_scan_missing_target_returns_400` | `def test_scan_missing_target_returns_400(self, client, auth)` |  |
| `test_scan_empty_target_string_returns_400` | `def test_scan_empty_target_string_returns_400(self, client, auth)` |  |
| `test_scan_invalid_mode_returns_400` | `def test_scan_invalid_mode_returns_400(self, client, auth)` |  |
| `test_scan_too_many_targets_returns_400` | `def test_scan_too_many_targets_returns_400(self, client, auth)` |  |
| `test_scan_body_not_json_returns_400` | `def test_scan_body_not_json_returns_400(self, client, auth)` |  |

### `TestScanDispatch` (line 218)

| Method | Signature | Summary |
|---|---|---|
| `test_scan_single_target_returns_202` | `def test_scan_single_target_returns_202(self, mock_bg, client, auth)` |  |
| `test_scan_returns_job_id` | `def test_scan_returns_job_id(self, mock_bg, client, auth)` |  |
| `test_scan_returns_targets_count` | `def test_scan_returns_targets_count(self, mock_bg, client, auth)` |  |
| `test_scan_multi_target_list` | `def test_scan_multi_target_list(self, mock_bg, client, auth)` |  |
| `test_scan_multi_target_comma_string` | `def test_scan_multi_target_comma_string(self, mock_bg, client, auth)` |  |
| `test_scan_returns_poll_url` | `def test_scan_returns_poll_url(self, mock_bg, client, auth)` |  |

### `TestScanStatus` (line 271)

| Method | Signature | Summary |
|---|---|---|
| `test_status_for_existing_job_returns_200` | `def test_status_for_existing_job_returns_200(self, mock_bg, client, auth)` |  |
| `test_status_response_has_required_keys` | `def test_status_response_has_required_keys(self, mock_bg, client, auth)` |  |
| `test_status_for_nonexistent_job_returns_404` | `def test_status_for_nonexistent_job_returns_404(self, client, auth)` |  |
| `test_status_without_auth_returns_401` | `def test_status_without_auth_returns_401(self, client, no_auth)` |  |

### `TestScanUrl` (line 307)

| Method | Signature | Summary |
|---|---|---|
| `test_scan_url_requires_url_field` | `def test_scan_url_requires_url_field(self, client, auth)` |  |
| `test_scan_url_rejects_non_http_scheme` | `def test_scan_url_rejects_non_http_scheme(self, client, auth)` |  |
| `test_scan_url_rejects_bare_string` | `def test_scan_url_rejects_bare_string(self, client, auth)` |  |
| `test_scan_url_valid_returns_200` | `def test_scan_url_valid_returns_200(self, mock_scanner_cls, client, auth)` |  |
| `test_scan_url_response_has_findings_key` | `def test_scan_url_response_has_findings_key(self, mock_scanner_cls, client, auth)` |  |

### `TestJobsList` (line 351)

| Method | Signature | Summary |
|---|---|---|
| `test_jobs_requires_auth` | `def test_jobs_requires_auth(self, client, no_auth)` |  |
| `test_jobs_returns_list` | `def test_jobs_returns_list(self, mock_bg, client, auth)` |  |

### `TestSecurityHeaders` (line 371)

All responses must include mandatory security headers.

| Method | Signature | Summary |
|---|---|---|
| `test_health_response_has_security_headers` | `def test_health_response_has_security_headers(self, client)` |  |
| `test_x_frame_options_is_deny` | `def test_x_frame_options_is_deny(self, client)` |  |
| `test_x_content_type_options_is_nosniff` | `def test_x_content_type_options_is_nosniff(self, client)` |  |

## Module functions

| Function | Signature | Summary |
|---|---|---|
| `flask_app` | `def flask_app()` | Build a Flask test app without binding to a port. |
| `client` | `def client(flask_app)` |  |
| `auth` | `def auth(monkeypatch)` | Sets ATHENA_API_KEY for the duration of a single test. |
| `no_auth` | `def no_auth()` |  |
| `bad_auth` | `def bad_auth()` |  |
| `resp_json` | `def resp_json(resp) -> dict` | Parse response JSON with a helpful error message on failure. |
