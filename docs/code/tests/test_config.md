<!-- GENERATED FILE - DO NOT EDIT BY HAND.
     Regenerate: python scripts/gen_module_docs.py
     Verify:     python scripts/gen_module_docs.py --check -->

# `tests/test_config.py`

> tests/test_config.py – Unit tests for FrameworkConfig and QuickConfigs Covers: * Default values and type correctness * All four QuickConfig profiles (stealth, balanced, aggressive, debug) * Environment variable ...

| Stat | Value |
|---|---|
| Source | `tests/test_config.py` |
| Lines | 314 (212 non-blank) |
| SHA-256 | `ae24306c8fe5025136c977d39c30c9ca9de78575c4be843a5ca16c13bb94753d` |
| Classes | 6 |
| Module functions | 0 |
| Public methods | 41 |

## Athena-internal imports

- `modules.framework_config`

## Classes

### `TestFrameworkConfigDefaults` (line 42)

FrameworkConfig must expose all required attributes with sensible defaults.

| Method | Signature | Summary |
|---|---|---|
| `test_operational_mode_attributes_exist` | `def test_operational_mode_attributes_exist(self)` |  |
| `test_operational_modes_are_booleans` | `def test_operational_modes_are_booleans(self)` |  |
| `test_http_timeout_is_positive_int` | `def test_http_timeout_is_positive_int(self)` |  |
| `test_http_max_retries_is_positive_int` | `def test_http_max_retries_is_positive_int(self)` |  |
| `test_stealth_delays_are_floats_and_ordered` | `def test_stealth_delays_are_floats_and_ordered(self)` |  |
| `test_thread_counts_are_positive_ints` | `def test_thread_counts_are_positive_ints(self)` |  |
| `test_new_api_security_attributes_exist` | `def test_new_api_security_attributes_exist(self)` |  |
| `test_compliance_attributes_exist` | `def test_compliance_attributes_exist(self)` |  |
| `test_max_targets_per_request_is_positive_int` | `def test_max_targets_per_request_is_positive_int(self)` |  |
| `test_audit_retention_days_is_positive_int` | `def test_audit_retention_days_is_positive_int(self)` |  |
| `test_log_file_is_non_empty_string` | `def test_log_file_is_non_empty_string(self)` |  |
| `test_audit_log_file_is_non_empty_string` | `def test_audit_log_file_is_non_empty_string(self)` |  |

### `TestEnvironmentOverrides` (line 107)

FrameworkConfig must pick up env vars correctly.

| Method | Signature | Summary |
|---|---|---|
| `test_http_timeout_override` | `def test_http_timeout_override(self, monkeypatch)` |  |
| `test_safe_mode_override_false` | `def test_safe_mode_override_false(self, monkeypatch)` |  |
| `test_require_api_key_can_be_disabled` | `def test_require_api_key_can_be_disabled(self, monkeypatch)` |  |
| `test_max_targets_override` | `def test_max_targets_override(self, monkeypatch)` |  |

### `TestConfigAccessors` (line 137)

Test the config dict-returning class methods.

| Method | Signature | Summary |
|---|---|---|
| `test_get_exploitation_config_keys` | `def test_get_exploitation_config_keys(self)` |  |
| `test_get_exploitation_config_safe_mode_is_bool` | `def test_get_exploitation_config_safe_mode_is_bool(self)` |  |
| `test_get_stealth_config_keys` | `def test_get_stealth_config_keys(self)` |  |
| `test_get_logging_config_keys` | `def test_get_logging_config_keys(self)` |  |
| `test_get_api_config_keys` | `def test_get_api_config_keys(self)` |  |
| `test_get_config_top_level_keys` | `def test_get_config_top_level_keys(self)` |  |
| `test_get_config_compliance_keys` | `def test_get_config_compliance_keys(self)` |  |
| `test_get_config_threading_keys` | `def test_get_config_threading_keys(self)` |  |

### `TestQuickConfigProfiles` (line 204)

Each profile must produce a coherent, self-consistent configuration.

| Method | Signature | Summary |
|---|---|---|
| `test_stealth_profile_disables_aggressive` | `def test_stealth_profile_disables_aggressive(self)` |  |
| `test_stealth_profile_uses_slow_delays` | `def test_stealth_profile_uses_slow_delays(self)` |  |
| `test_aggressive_profile_disables_stealth` | `def test_aggressive_profile_disables_stealth(self)` |  |
| `test_aggressive_profile_uses_fast_delays` | `def test_aggressive_profile_uses_fast_delays(self)` |  |
| `test_balanced_profile_moderate_settings` | `def test_balanced_profile_moderate_settings(self)` |  |
| `test_debug_profile_enables_verbosity` | `def test_debug_profile_enables_verbosity(self)` |  |
| `test_aggressive_profile_increases_scanning_threads` | `def test_aggressive_profile_increases_scanning_threads(self)` |  |

### `TestLoadConfig` (line 247)

load_config() must map profile names to QuickConfigs methods.

| Method | Signature | Summary |
|---|---|---|
| `test_load_stealth_profile_by_name` | `def test_load_stealth_profile_by_name(self)` |  |
| `test_load_aggressive_profile_by_name` | `def test_load_aggressive_profile_by_name(self)` |  |
| `test_load_unknown_profile_falls_back_to_balanced` | `def test_load_unknown_profile_falls_back_to_balanced(self, capsys)` |  |
| `test_load_config_case_insensitive` | `def test_load_config_case_insensitive(self)` |  |

### `TestPayloadLoading` (line 276)

_load_payloads() must return valid dicts; gracefully handle missing files.

| Method | Signature | Summary |
|---|---|---|
| `test_load_payloads_returns_dict` | `def test_load_payloads_returns_dict(self)` |  |
| `test_load_payloads_has_required_keys` | `def test_load_payloads_has_required_keys(self)` |  |
| `test_load_payloads_fallback_on_missing_file` | `def test_load_payloads_fallback_on_missing_file(self, monkeypatch, tmp_path)` | When payloads.json does not exist the function must return a safe default. |
| `test_waf_bypass_techniques_is_dict` | `def test_waf_bypass_techniques_is_dict(self)` |  |
| `test_payload_templates_is_dict` | `def test_payload_templates_is_dict(self)` |  |
| `test_load_payloads_from_custom_json` | `def test_load_payloads_from_custom_json(self, tmp_path)` | _load_payloads reads a custom file containing valid JSON. |
