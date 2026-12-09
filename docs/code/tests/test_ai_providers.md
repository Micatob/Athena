<!-- GENERATED FILE - DO NOT EDIT BY HAND.
     Regenerate: python scripts/gen_module_docs.py
     Verify:     python scripts/gen_module_docs.py --check -->

# `tests/test_ai_providers.py`

> tests/test_ai_providers.py – Sprint 03: Unified AI Provider Interface Mocked tests for the unified provider interface (Groq / Gemini / OpenRouter, plus the preserved DeepSeek adapter).

| Stat | Value |
|---|---|
| Source | `tests/test_ai_providers.py` |
| Lines | 368 (276 non-blank) |
| SHA-256 | `ec4d1cc883164470c6b52b3693479b2cccc269c9e34de15505f8fe6012932b1c` |
| Classes | 6 |
| Module functions | 1 |
| Public methods | 21 |

## Athena-internal imports

- `modules`
- `modules.ai_integration`

## Classes

### `_FakeResponse` (line 59)

| Method | Signature | Summary |
|---|---|---|
| `raise_for_status` | `def raise_for_status(self)` |  |
| `json` | `def json(self)` |  |

### `_FakeAsyncClient` (line 76)

Records every request and returns whatever the handler supplies.

| Method | Signature | Summary |
|---|---|---|
| `post` | `def post(self, url, headers=None, params=None, json=None, timeout=None)` |  |

### `TestProviderSuccessPaths` (line 131)

| Method | Signature | Summary |
|---|---|---|
| `test_groq_success` | `async def test_groq_success(self, hermetic, monkeypatch)` |  |
| `test_gemini_success` | `async def test_gemini_success(self, hermetic, monkeypatch)` |  |
| `test_openrouter_success` | `async def test_openrouter_success(self, hermetic, monkeypatch)` |  |
| `test_deepseek_still_supported` | `async def test_deepseek_still_supported(self, hermetic, monkeypatch)` |  |

### `TestProviderErrorHandling` (line 194)

| Method | Signature | Summary |
|---|---|---|
| `test_missing_api_key_disables_engine` | `async def test_missing_api_key_disables_engine(self, hermetic, monkeypatch)` |  |
| `test_invalid_api_key_does_not_fail_over` | `async def test_invalid_api_key_does_not_fail_over(self, hermetic, monkeypatch)` | 401 is a configuration error: report it, do not move the prompt. |
| `test_rate_limit_falls_back_to_next_provider` | `async def test_rate_limit_falls_back_to_next_provider(self, hermetic, monkeypatch)` |  |
| `test_timeout_falls_back_to_next_provider` | `async def test_timeout_falls_back_to_next_provider(self, hermetic, monkeypatch)` |  |
| `test_malformed_response_body_is_rejected` | `async def test_malformed_response_body_is_rejected(self, hermetic, monkeypatch)` |  |
| `test_empty_response_body_is_reported` | `async def test_empty_response_body_is_reported(self, hermetic, monkeypatch)` |  |
| `test_invalid_model_does_not_fail_over` | `async def test_invalid_model_does_not_fail_over(self, hermetic, monkeypatch)` |  |

### `TestProviderSelection` (line 296)

| Method | Signature | Summary |
|---|---|---|
| `test_explicit_provider_selection` | `def test_explicit_provider_selection(self, hermetic, monkeypatch)` |  |
| `test_only_configured_providers_are_used` | `def test_only_configured_providers_are_used(self, hermetic, monkeypatch)` |  |
| `test_model_selection_precedence` | `def test_model_selection_precedence(self, hermetic, monkeypatch)` |  |
| `test_normalized_response_format` | `def test_normalized_response_format(self, hermetic)` |  |

### `TestBackwardCompatibility` (line 342)

| Method | Signature | Summary |
|---|---|---|
| `test_existing_ai_calls_still_work` | `async def test_existing_ai_calls_still_work(self, hermetic, monkeypatch)` | The public helpers other Athena modules call keep working. |
| `test_public_surface_unchanged` | `def test_public_surface_unchanged(self, hermetic)` |  |
| `test_rejection_error_is_public` | `def test_rejection_error_is_public(self)` |  |

## Module functions

| Function | Signature | Summary |
|---|---|---|
| `hermetic` | `def hermetic(monkeypatch)` | No provider keys and no .env leakage; sleeps are instant. |
