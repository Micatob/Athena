<!-- GENERATED FILE - DO NOT EDIT BY HAND.
     Regenerate: python scripts/gen_module_docs.py
     Verify:     python scripts/gen_module_docs.py --check -->

# `tests/test_ai_integration.py`

> tests/test_ai_integration.py – AI Integration Module Tests Covers: * AIReasoningType classification * Deterministic deduplication * Priority scoring * Attack path analysis * Report narrative generation * ...

| Stat | Value |
|---|---|
| Source | `tests/test_ai_integration.py` |
| Lines | 1009 (828 non-blank) |
| SHA-256 | `9b2a52e667eb567711ed9436df0603147e58adcca61db58d504282effdfc2c97` |
| Classes | 23 |
| Module functions | 3 |
| Public methods | 65 |

## Athena-internal imports

- `modules`
- `modules.ai_integration`

## Classes

### `TestAIReasoningType` (line 87)

| Method | Signature | Summary |
|---|---|---|
| `test_fact_value` | `def test_fact_value(self)` |  |
| `test_inference_value` | `def test_inference_value(self)` |  |
| `test_hypothesis_value` | `def test_hypothesis_value(self)` |  |
| `test_recommendation_value` | `def test_recommendation_value(self)` |  |

### `TestAIStatement` (line 101)

| Method | Signature | Summary |
|---|---|---|
| `test_to_dict` | `def test_to_dict(self)` |  |
| `test_default_timestamp` | `def test_default_timestamp(self)` |  |

### `TestAICorrelationResult` (line 125)

| Method | Signature | Summary |
|---|---|---|
| `test_to_dict` | `def test_to_dict(self)` |  |

### `TestAICorrelation` (line 141)

| Method | Signature | Summary |
|---|---|---|
| `test_dedup_removes_duplicates` | `async def test_dedup_removes_duplicates(self, ai, sample_findings)` |  |
| `test_correlation_preserves_unique` | `async def test_correlation_preserves_unique(self, ai, sample_findings)` |  |
| `test_correlation_with_engagement_filter` | `async def test_correlation_with_engagement_filter(self, ai, sample_findings)` |  |

### `TestPriorityScoring` (line 162)

| Method | Signature | Summary |
|---|---|---|
| `test_critical_higher_than_medium` | `async def test_critical_higher_than_medium(self, ai)` |  |
| `test_confirmed_higher_than_discovered` | `async def test_confirmed_higher_than_discovered(self, ai)` |  |

### `TestAttackPathAnalysis` (line 181)

| Method | Signature | Summary |
|---|---|---|
| `test_finds_confirmed_paths` | `async def test_finds_confirmed_paths(self, ai)` |  |
| `test_finds_potential_paths` | `async def test_finds_potential_paths(self, ai)` |  |

### `TestReportNarrative` (line 211)

| Method | Signature | Summary |
|---|---|---|
| `test_deterministic_narrative` | `def test_deterministic_narrative(self, ai)` |  |

### `TestLLMPayloadRedaction` (line 230)

| Method | Signature | Summary |
|---|---|---|
| `test_redacted_for_llm_never_leaks_values` | `def test_redacted_for_llm_never_leaks_values(self, ai)` |  |
| `test_redacted_for_llm_preserves_context` | `def test_redacted_for_llm_preserves_context(self, ai)` |  |

### `TestProviderResolution` (line 250)

| Method | Signature | Summary |
|---|---|---|
| `test_explicit_key_defaults_to_gemini` | `def test_explicit_key_defaults_to_gemini(self, monkeypatch)` |  |
| `test_env_provider_wins` | `def test_env_provider_wins(self, monkeypatch)` |  |
| `test_first_configured_key_wins` | `def test_first_configured_key_wins(self, monkeypatch)` |  |
| `test_no_keys_falls_back_to_gemini` | `def test_no_keys_falls_back_to_gemini(self, monkeypatch)` |  |
| `test_failure_counters_track_total_and_per_provider` | `def test_failure_counters_track_total_and_per_provider(self, monkeypatch)` |  |
| `test_default_models_per_provider` | `def test_default_models_per_provider(self, monkeypatch)` |  |
| `test_explicit_model_overrides` | `def test_explicit_model_overrides(self, monkeypatch)` |  |
| `test_configured_providers_reflects_env` | `def test_configured_providers_reflects_env(self, monkeypatch)` |  |

### `_FakeResponse` (line 331)

| Method | Signature | Summary |
|---|---|---|
| `raise_for_status` | `def raise_for_status(self)` |  |
| `json` | `def json(self)` |  |

### `_FakeAsyncClient` (line 342)

| Method | Signature | Summary |
|---|---|---|
| `post` | `def post(self, url, headers=None, params=None, json=None, timeout=None)` |  |

### `TestLLMTransport` (line 362)

| Method | Signature | Summary |
|---|---|---|
| `test_gemini_dispatch` | `async def test_gemini_dispatch(self, monkeypatch)` |  |
| `test_groq_openai_dispatch` | `async def test_groq_openai_dispatch(self, monkeypatch)` |  |
| `test_deepseek_openai_dispatch` | `async def test_deepseek_openai_dispatch(self, monkeypatch)` |  |
| `test_openrouter_openai_dispatch` | `async def test_openrouter_openai_dispatch(self, monkeypatch)` |  |
| `test_failover_reaches_openrouter_after_groq` | `async def test_failover_reaches_openrouter_after_groq(self, monkeypatch)` |  |
| `test_disabled_engine_never_calls` | `async def test_disabled_engine_never_calls(self, monkeypatch)` |  |

### `TestLLMFailover` (line 473)

| Method | Signature | Summary |
|---|---|---|
| `test_primary_answers_without_failover` | `async def test_primary_answers_without_failover(self, monkeypatch)` |  |
| `test_failover_to_next_configured_provider` | `async def test_failover_to_next_configured_provider(self, monkeypatch)` |  |
| `test_all_providers_fail_returns_none` | `async def test_all_providers_fail_returns_none(self, monkeypatch)` |  |
| `test_transport_error_triggers_failover` | `async def test_transport_error_triggers_failover(self, monkeypatch)` |  |

### `TestJSONExtraction` (line 578)

| Method | Signature | Summary |
|---|---|---|
| `test_bare_json` | `def test_bare_json(self)` |  |
| `test_markdown_fenced_json` | `def test_markdown_fenced_json(self)` |  |
| `test_fenced_with_lang_variant` | `def test_fenced_with_lang_variant(self)` |  |
| `test_non_json_returns_none` | `def test_non_json_returns_none(self)` |  |

### `TestFalsePositiveTriage` (line 598)

| Method | Signature | Summary |
|---|---|---|
| `test_verdicts_become_hypotheses` | `async def test_verdicts_become_hypotheses(self, ai, monkeypatch)` |  |
| `test_disabled_returns_empty` | `async def test_disabled_returns_empty(self, monkeypatch)` |  |

### `TestReconAnalysis` (line 629)

| Method | Signature | Summary |
|---|---|---|
| `test_recon_statements` | `async def test_recon_statements(self, ai, monkeypatch)` |  |

### `TestEnsembleTriage` (line 648)

| Method | Signature | Summary |
|---|---|---|
| `test_no_keys_returns_empty` | `async def test_no_keys_returns_empty(self, monkeypatch)` |  |
| `test_aggregates_providers` | `async def test_aggregates_providers(self, monkeypatch)` |  |

### `TestDeterministicDedup` (line 681)

| Method | Signature | Summary |
|---|---|---|
| `test_compute_dedup_key` | `def test_compute_dedup_key(self, ai)` |  |
| `test_normalize_title` | `def test_normalize_title(self, ai)` |  |
| `test_normalize_asset` | `def test_normalize_asset(self, ai)` |  |
| `test_finding_label_falls_back_to_type_and_url` | `def test_finding_label_falls_back_to_type_and_url(self)` |  |

### `_FlakyClient` (line 721)

Async client that raises HTTP 429 for the first N POST attempts.

| Method | Signature | Summary |
|---|---|---|
| `post` | `def post(self, url, headers=None, params=None, json=None, timeout=None)` |  |

### `TestRateLimitHandling` (line 750)

| Method | Signature | Summary |
|---|---|---|
| `test_429_is_retried_then_succeeds` | `async def test_429_is_retried_then_succeeds(self, monkeypatch)` |  |
| `test_persistent_429_opens_provider_cooldown` | `async def test_persistent_429_opens_provider_cooldown(self, monkeypatch)` |  |

### `TestValidateFindings` (line 784)

| Method | Signature | Summary |
|---|---|---|
| `test_returns_typed_result_with_global_index` | `async def test_returns_typed_result_with_global_index(self, ai, monkeypatch)` |  |
| `test_batch_limit_bounds_api_calls` | `async def test_batch_limit_bounds_api_calls(self, ai, monkeypatch)` |  |
| `test_unavailable_llm_does_not_raise` | `async def test_unavailable_llm_does_not_raise(self, ai, monkeypatch)` |  |
| `test_disabled_engine_returns_none` | `async def test_disabled_engine_returns_none(self, monkeypatch)` |  |

### `TestDedupAggregation` (line 853)

| Method | Signature | Summary |
|---|---|---|
| `test_duplicates_collapse_to_one_statement` | `async def test_duplicates_collapse_to_one_statement(self, ai)` |  |
| `test_no_duplicates_yields_no_dedup_statement` | `async def test_no_duplicates_yields_no_dedup_statement(self, ai)` |  |

### `TestConnectivityFastPath` (line 893)

A dead local network (DNS) must warn once and skip, never scroll.

| Method | Signature | Summary |
|---|---|---|
| `test_dns_failure_warns_once_cools_all_no_retry` | `async def test_dns_failure_warns_once_cools_all_no_retry(self, monkeypatch, caplog)` |  |
| `test_socket_gaierror_counts_as_connectivity` | `async def test_socket_gaierror_counts_as_connectivity(self, monkeypatch)` |  |
| `test_http_error_does_not_arm_offline` | `async def test_http_error_does_not_arm_offline(self, monkeypatch)` |  |
| `test_offline_window_skips_transport` | `async def test_offline_window_skips_transport(self, monkeypatch)` |  |
| `test_warnings_collapse_process_wide` | `async def test_warnings_collapse_process_wide(self, monkeypatch, caplog)` |  |

## Module functions

| Function | Signature | Summary |
|---|---|---|
| `ai` | `def ai()` |  |
| `sample_findings` | `def sample_findings()` |  |
| `clean_rate_limit_state` | `def clean_rate_limit_state()` | Module-level rate-limit state must not leak between tests. |
