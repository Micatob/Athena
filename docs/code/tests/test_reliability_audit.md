<!-- GENERATED FILE - DO NOT EDIT BY HAND.
     Regenerate: python scripts/gen_module_docs.py
     Verify:     python scripts/gen_module_docs.py --check -->

# `tests/test_reliability_audit.py`

> tests/test_reliability_audit.py — Sprint 15 reliability & security audit.

| Stat | Value |
|---|---|
| Source | `tests/test_reliability_audit.py` |
| Lines | 342 (254 non-blank) |
| SHA-256 | `9f938e05dc3ca23617bc05fdf3843ac563ee2b338de97190d0e943b4931afaf8` |
| Classes | 5 |
| Module functions | 2 |
| Public methods | 21 |

## Athena-internal imports

- `modules.agent_assessment`
- `modules.ai_integration`
- `modules.engagement`
- `modules.findings`
- `modules.operation_control`

## Classes

### `TestProviderConfiguration` (line 51)

| Method | Signature | Summary |
|---|---|---|
| `test_invalid_explicit_provider_raises_clear_error` | `def test_invalid_explicit_provider_raises_clear_error(self, monkeypatch)` |  |
| `test_invalid_provider_never_selects_another_vendor` | `def test_invalid_provider_never_selects_another_vendor(self, monkeypatch)` |  |
| `test_config_error_does_not_leak_secrets` | `def test_config_error_does_not_leak_secrets(self, monkeypatch)` |  |
| `test_ai_integration_construction_fails_loudly` | `def test_ai_integration_construction_fails_loudly(self, monkeypatch)` |  |
| `test_valid_explicit_provider_still_resolves` | `def test_valid_explicit_provider_still_resolves(self, monkeypatch)` |  |
| `test_unset_provider_keeps_priority_fallback` | `def test_unset_provider_keeps_priority_fallback(self, monkeypatch)` |  |

### `TestProofRulesFailClosed` (line 108)

| Method | Signature | Summary |
|---|---|---|
| `test_2xx_without_body_is_not_proof` | `def test_2xx_without_body_is_not_proof(self)` |  |
| `test_2xx_with_blank_body_is_not_proof` | `def test_2xx_with_blank_body_is_not_proof(self)` |  |
| `test_soft404_html_body_is_not_proof` | `def test_soft404_html_body_is_not_proof(self)` |  |
| `test_not_found_text_body_is_not_proof` | `def test_not_found_text_body_is_not_proof(self)` |  |
| `test_error_page_json_body_is_not_proof` | `def test_error_page_json_body_is_not_proof(self)` |  |
| `test_2xx_with_real_content_is_proof` | `def test_2xx_with_real_content_is_proof(self)` |  |
| `test_4xx_with_body_is_still_not_proof` | `def test_4xx_with_body_is_still_not_proof(self)` |  |
| `test_failed_tool_status_is_never_proof` | `def test_failed_tool_status_is_never_proof(self)` |  |

### `_Soft404Handler` (line 151)

**Bases:** `tvv._VulnLabHandler`

/soft404 answers 200 with an error page (classic soft-404).

| Method | Signature | Summary |
|---|---|---|
| `do_GET` | `def do_GET(self)` |  |

### `TestSoft404EndToEnd` (line 182)

| Method | Signature | Summary |
|---|---|---|
| `test_soft404_200_never_confirms_or_supports` | `async def test_soft404_200_never_confirms_or_supports(self, tmp_path, soft404_lab)` |  |
| `test_real_content_still_supports` | `async def test_real_content_still_supports(self, tmp_path, soft404_lab)` | Fail-closed must not make real content unsupportable. |

### `TestCheckpointResumeAuthorization` (line 231)

| Method | Signature | Summary |
|---|---|---|
| `test_resume_refuses_changed_target_scope` | `async def test_resume_refuses_changed_target_scope(self, tmp_path, vuln_lab)` |  |
| `test_resume_refuses_tampered_missing_targets` | `async def test_resume_refuses_tampered_missing_targets(self, tmp_path, vuln_lab)` |  |
| `test_resume_refuses_revoked_engagement` | `async def test_resume_refuses_revoked_engagement(self, tmp_path, vuln_lab)` |  |
| `test_unchanged_scope_still_resumes` | `async def test_unchanged_scope_still_resumes(self, tmp_path, vuln_lab)` | Backward compatibility: identical scope must still resume. |

## Module functions

| Function | Signature | Summary |
|---|---|---|
| `vuln_lab` | `def vuln_lab()` | Local vulnerable + secure-control lab (shared fixture handler). |
| `soft404_lab` | `def soft404_lab()` |  |
