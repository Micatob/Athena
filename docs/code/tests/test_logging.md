<!-- GENERATED FILE - DO NOT EDIT BY HAND.
     Regenerate: python scripts/gen_module_docs.py
     Verify:     python scripts/gen_module_docs.py --check -->

# `tests/test_logging.py`

> tests/test_logging.py – Unit tests for logging_config and PayloadManager Covers: AuditLogger: * Writes valid JSON entries to the log file * log_action() fields (user, action, target, status, details) * log_data_access() ...

| Stat | Value |
|---|---|
| Source | `tests/test_logging.py` |
| Lines | 380 (296 non-blank) |
| SHA-256 | `0385f9212bbd87dda92df68b47d25fca1e381b0ce58d6e42fcc36996d1ecae43` |
| Classes | 4 |
| Module functions | 0 |
| Public methods | 36 |

## Athena-internal imports

- `modules.logging_config`
- `modules.payload_manager`

## Classes

### `TestAuditLogger` (line 62)

AuditLogger must write well-formed JSON compliance events.

| Method | Signature | Summary |
|---|---|---|
| `audit` | `def audit(self, tmp_path)` |  |
| `test_log_action_writes_valid_json` | `def test_log_action_writes_valid_json(self, audit)` |  |
| `test_log_action_contains_required_fields` | `def test_log_action_contains_required_fields(self, audit)` |  |
| `test_log_action_contains_timestamp` | `def test_log_action_contains_timestamp(self, audit)` |  |
| `test_log_data_access_gdpr_fields` | `def test_log_data_access_gdpr_fields(self, audit)` |  |
| `test_log_pci_event_pci_fields` | `def test_log_pci_event_pci_fields(self, audit)` |  |
| `test_log_scope_change_fields` | `def test_log_scope_change_fields(self, audit)` |  |
| `test_log_consent_granted` | `def test_log_consent_granted(self, audit)` |  |
| `test_log_consent_withdrawn` | `def test_log_consent_withdrawn(self, audit)` |  |
| `test_multiple_events_write_multiple_lines` | `def test_multiple_events_write_multiple_lines(self, audit)` |  |
| `test_audit_logger_does_not_propagate` | `def test_audit_logger_does_not_propagate(self, audit)` |  |

### `TestSilentProbeFilter` (line 190)

SilentProbeFilter must suppress expected network noise at ERROR level.

| Method | Signature | Summary |
|---|---|---|
| `test_suppresses_connection_refused_at_error` | `def test_suppresses_connection_refused_at_error(self)` |  |
| `test_suppresses_timeout_at_error` | `def test_suppresses_timeout_at_error(self)` |  |
| `test_allows_genuine_exception_through` | `def test_allows_genuine_exception_through(self)` |  |
| `test_allows_traceback_through` | `def test_allows_traceback_through(self)` |  |
| `test_allows_info_records_unconditionally` | `def test_allows_info_records_unconditionally(self)` |  |
| `test_allows_unrelated_error_messages` | `def test_allows_unrelated_error_messages(self)` |  |

### `TestColoredFormatter` (line 237)

ColoredFormatter must inject ANSI codes into the levelname field.

| Method | Signature | Summary |
|---|---|---|
| `test_format_injects_ansi_in_levelname` | `def test_format_injects_ansi_in_levelname(self)` |  |
| `test_format_contains_original_message` | `def test_format_contains_original_message(self)` |  |

### `TestPayloadManager` (line 267)

PayloadManager must provide correct payload retrieval and management.

| Method | Signature | Summary |
|---|---|---|
| `test_list_categories_non_empty` | `def test_list_categories_non_empty(self)` |  |
| `test_list_categories_contains_known_types` | `def test_list_categories_contains_known_types(self)` |  |
| `test_get_payloads_default_profile_non_empty` | `def test_get_payloads_default_profile_non_empty(self)` |  |
| `test_get_payloads_time_based_profile` | `def test_get_payloads_time_based_profile(self)` |  |
| `test_get_payloads_includes_aggressive_when_flag_set` | `def test_get_payloads_includes_aggressive_when_flag_set(self)` |  |
| `test_get_payloads_deduplicates` | `def test_get_payloads_deduplicates(self)` |  |
| `test_get_payloads_ssrf_cloud_metadata` | `def test_get_payloads_ssrf_cloud_metadata(self)` |  |
| `test_register_payload_adds_to_custom` | `def test_register_payload_adds_to_custom(self)` |  |
| `test_register_payload_metadata_stored` | `def test_register_payload_metadata_stored(self)` |  |
| `test_load_custom_payloads_from_file` | `def test_load_custom_payloads_from_file(self, tmp_path)` |  |
| `test_load_custom_payloads_flat_list` | `def test_load_custom_payloads_flat_list(self, tmp_path)` |  |
| `test_load_custom_payloads_raises_on_missing_file` | `def test_load_custom_payloads_raises_on_missing_file(self)` |  |
| `test_load_custom_payloads_raises_on_invalid_json` | `def test_load_custom_payloads_raises_on_invalid_json(self, tmp_path)` |  |
| `test_export_effective_payloads_structure` | `def test_export_effective_payloads_structure(self)` |  |
| `test_get_waf_bypass_returns_list` | `def test_get_waf_bypass_returns_list(self)` |  |
| `test_get_waf_bypass_unknown_type_returns_empty_list` | `def test_get_waf_bypass_unknown_type_returns_empty_list(self)` |  |
| `test_get_all_profiles_returns_sorted_list` | `def test_get_all_profiles_returns_sorted_list(self)` |  |
