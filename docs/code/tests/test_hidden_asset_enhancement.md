<!-- GENERATED FILE - DO NOT EDIT BY HAND.
     Regenerate: python scripts/gen_module_docs.py
     Verify:     python scripts/gen_module_docs.py --check -->

# `tests/test_hidden_asset_enhancement.py`

> _(no module docstring - consider adding one)_

| Stat | Value |
|---|---|
| Source | `tests/test_hidden_asset_enhancement.py` |
| Lines | 334 (280 non-blank) |
| SHA-256 | `d373db8863116cb3bc0e85f14c2847f7045518137e11e0081c18a9c24dc36635` |
| Classes | 5 |
| Module functions | 0 |
| Public methods | 30 |

## Athena-internal imports

- `modules`
- `modules.ai_integration`
- `modules.hidden_asset_scanner`
- `modules.post_exploitation.enumeration`

## Classes

### `_AsyncCtx` (line 13)

| Method | Signature | Summary |
|---|---|---|

### `TestHiddenAssetScanner` (line 32)

| Method | Signature | Summary |
|---|---|---|
| `test_scanner_initialization` | `def test_scanner_initialization(self)` |  |
| `test_classify_path` | `def test_classify_path(self)` |  |
| `test_determine_severity` | `def test_determine_severity(self)` |  |
| `test_hidden_paths_not_empty` | `def test_hidden_paths_not_empty(self)` |  |
| `test_backup_extensions` | `def test_backup_extensions(self)` |  |
| `test_build_results` | `def test_build_results(self)` |  |
| `test_run_returns_dict` | `async def test_run_returns_dict(self)` |  |
| `test_run_normalizes_bare_hostname` | `async def test_run_normalizes_bare_hostname(self)` |  |
| `test_run_survives_task_failure` | `async def test_run_survives_task_failure(self)` |  |
| `test_run_live` | `async def test_run_live(self)` |  |
| `test_closed_passes` | `def test_closed_passes(self)` |  |
| `test_bounded_concurrency_defaults` | `def test_bounded_concurrency_defaults(self)` |  |
| `test_concurrency_and_budget_configurable` | `def test_concurrency_and_budget_configurable(self)` |  |
| `test_probe_respects_budget` | `async def test_probe_respects_budget(self)` |  |
| `test_probe_returns_none_for_non_200` | `async def test_probe_returns_none_for_non_200(self)` |  |
| `test_scan_paths_dedupes_and_records` | `async def test_scan_paths_dedupes_and_records(self)` |  |
| `test_scan_paths_ignores_non_200` | `async def test_scan_paths_ignores_non_200(self)` |  |

### `TestAIIntegrationEnhancements` (line 228)

| Method | Signature | Summary |
|---|---|---|
| `test_prompts_contain_new_keys` | `def test_prompts_contain_new_keys(self)` | Verify new prompt templates are registered. |
| `test_prompts_have_no_minor` | `def test_prompts_have_no_minor(self)` | 'minor' may only appear to forbid its use, never to classify a finding. |
| `test_validate_hidden_assets_returns_empty_when_disabled` | `async def test_validate_hidden_assets_returns_empty_when_disabled(self)` |  |
| `test_validate_post_exploitation_returns_empty_when_disabled` | `async def test_validate_post_exploitation_returns_empty_when_disabled(self)` |  |
| `test_analyze_misconfigurations_returns_empty_when_disabled` | `async def test_analyze_misconfigurations_returns_empty_when_disabled(self)` |  |
| `test_provider_groq_available` | `def test_provider_groq_available(self)` |  |

### `TestPostExploitationEnhancements` (line 273)

| Method | Signature | Summary |
|---|---|---|
| `test_enum_class_has_new_methods` | `def test_enum_class_has_new_methods(self)` |  |
| `test_hidden_files_method_signature` | `def test_hidden_files_method_signature(self)` |  |
| `test_backup_files_method_signature` | `def test_backup_files_method_signature(self)` |  |

### `TestShippedWordlist` (line 298)

| Method | Signature | Summary |
|---|---|---|
| `test_shipped_wordlist_loads` | `def test_shipped_wordlist_loads(self)` |  |
| `test_shipped_wordlist_skips_comments_and_blanks` | `def test_shipped_wordlist_skips_comments_and_blanks(self, tmp_path)` |  |
| `test_active_paths_falls_back_when_file_missing` | `def test_active_paths_falls_back_when_file_missing(self, monkeypatch)` |  |
| `test_active_paths_prefers_shipped_file` | `def test_active_paths_prefers_shipped_file(self)` |  |
