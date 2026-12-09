<!-- GENERATED FILE - DO NOT EDIT BY HAND.
     Regenerate: python scripts/gen_module_docs.py
     Verify:     python scripts/gen_module_docs.py --check -->

# `tests/test_api_agent.py`

> tests/test_api_agent.py — Sprint 08: API agent progress + /agent/run.

| Stat | Value |
|---|---|
| Source | `tests/test_api_agent.py` |
| Lines | 328 (258 non-blank) |
| SHA-256 | `332e8f75988ad1607e40b3aeb7222e750570f3a7bab185438819fcd278863bf6` |
| Classes | 3 |
| Module functions | 5 |
| Public methods | 16 |

## Athena-internal imports

- `athena`
- `modules.agent_assessment`
- `modules.engagement`

## Classes

### `TestAgentRunEndpoint` (line 89)

| Method | Signature | Summary |
|---|---|---|
| `test_requires_api_key` | `def test_requires_api_key(self, client, no_auth)` |  |
| `test_missing_objective_returns_400` | `def test_missing_objective_returns_400(self, client, auth)` |  |
| `test_missing_target_returns_400` | `def test_missing_target_returns_400(self, client, auth)` |  |
| `test_body_not_json_returns_400` | `def test_body_not_json_returns_400(self, client, auth)` |  |
| `test_denied_target_returns_403` | `def test_denied_target_returns_403(self, mock_authz, client, auth)` |  |
| `test_authorized_run_returns_202` | `def test_authorized_run_returns_202(self, mock_authz, mock_bg, client, auth)` |  |
| `test_agent_job_visible_in_jobs` | `def test_agent_job_visible_in_jobs(self, mock_authz, mock_bg, client, auth)` |  |
| `test_status_exposes_agent_progress` | `def test_status_exposes_agent_progress(self, mock_authz, mock_bg, client, auth)` |  |

### `TestAgentProgressSanitization` (line 189)

| Method | Signature | Summary |
|---|---|---|
| `job` | `def job(self, monkeypatch, tmp_path)` |  |
| `test_whitelist_drops_sensitive_fields` | `def test_whitelist_drops_sensitive_fields(self, job)` |  |
| `test_text_fields_are_sanitized` | `def test_text_fields_are_sanitized(self, job)` |  |
| `test_progress_notifies_sse_subscribers` | `def test_progress_notifies_sse_subscribers(self, job)` |  |
| `test_unknown_job_does_not_raise` | `def test_unknown_job_does_not_raise(self)` |  |
| `test_error_text_redacts_url_keys` | `def test_error_text_redacts_url_keys(self)` |  |

### `TestBackgroundAgentRunner` (line 271)

| Method | Signature | Summary |
|---|---|---|
| `test_runner_fails_closed_without_engagement` | `async def test_runner_fails_closed_without_engagement(self, monkeypatch)` |  |
| `test_runner_reports_progress_and_completes` | `async def test_runner_reports_progress_and_completes(self, monkeypatch)` |  |

## Module functions

| Function | Signature | Summary |
|---|---|---|
| `flask_app` | `def flask_app()` |  |
| `client` | `def client(flask_app)` |  |
| `auth` | `def auth(monkeypatch)` |  |
| `no_auth` | `def no_auth()` |  |
| `resp_json` | `def resp_json(resp)` |  |
