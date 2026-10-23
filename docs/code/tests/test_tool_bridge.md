<!-- GENERATED FILE - DO NOT EDIT BY HAND.
     Regenerate: python scripts/gen_module_docs.py
     Verify:     python scripts/gen_module_docs.py --check -->

# `tests/test_tool_bridge.py`

> Tests for the external tool bridge (nuclei adapter) Everything runs against fakes: no binary is executed and no network is touched.  The contract under test is the one the pipeline relies on - clean degradation when the ...

| Stat | Value |
|---|---|
| Source | `tests/test_tool_bridge.py` |
| Lines | 627 (461 non-blank) |
| SHA-256 | `feacb7413b6a84833bb9519ddc1d9628bb59c009f282f20e32eb10204e4a11a6` |
| Classes | 0 |
| Module functions | 48 |
| Public methods | 0 |

## Athena-internal imports

- `athena`
- `modules`

## Module functions

| Function | Signature | Summary |
|---|---|---|
| `test_disabled_run_is_reported_not_silently_skipped` | `def test_disabled_run_is_reported_not_silently_skipped()` |  |
| `test_missing_binary_is_a_structured_skip` | `def test_missing_binary_is_a_structured_skip(monkeypatch)` |  |
| `test_empty_target_is_skipped` | `def test_empty_target_is_skipped(monkeypatch)` |  |
| `test_find_binary_returns_none_when_absent` | `def test_find_binary_returns_none_when_absent(monkeypatch)` |  |
| `test_executes_with_jsonl_and_severity_filter` | `def test_executes_with_jsonl_and_severity_filter(monkeypatch)` |  |
| `test_older_binary_falls_back_to_json_file` | `def test_older_binary_falls_back_to_json_file(monkeypatch)` |  |
| `test_failure_returns_reason_without_findings` | `def test_failure_returns_reason_without_findings(monkeypatch)` |  |
| `test_timeout_is_reported` | `def test_timeout_is_reported(monkeypatch)` |  |
| `test_parser_extracts_evidence_backed_findings` | `def test_parser_extracts_evidence_backed_findings()` |  |
| `test_parser_maps_every_severity` | `def test_parser_maps_every_severity()` |  |
| `test_parser_skips_malformed_and_urlless_events` | `def test_parser_skips_malformed_and_urlless_events()` |  |
| `test_parser_deduplicates_identical_matches` | `def test_parser_deduplicates_identical_matches()` |  |
| `test_parser_caps_flood` | `def test_parser_caps_flood()` |  |
| `test_notice_lines` | `def test_notice_lines(summary, needle)` |  |
| `test_notice_of_none_is_empty` | `def test_notice_of_none_is_empty()` |  |
| `test_run_external_scan_degrades_cleanly` | `def test_run_external_scan_degrades_cleanly(monkeypatch, capsys)` |  |
| `test_run_external_scan_respects_no_nuclei_flag` | `def test_run_external_scan_respects_no_nuclei_flag(monkeypatch, capsys)` |  |
| `test_run_external_scan_never_raises` | `def test_run_external_scan_never_raises(monkeypatch, capsys)` |  |
| `test_report_carries_external_tool_status` | `def test_report_carries_external_tool_status(tmp_path)` |  |
| `test_html_renders_external_tool_section` | `def test_html_renders_external_tool_section()` |  |
| `test_html_omits_tool_section_when_none_ran` | `def test_html_omits_tool_section_when_none_ran()` |  |
| `test_run_process_reports_success_for_a_real_process` | `def test_run_process_reports_success_for_a_real_process(tmp_path)` | Regression: ``ok`` must come from the actual return code A live stand-in binary once reported 'failed: exit code 0' because the return code was read from an uninitialised local |
| `test_run_process_reports_failure_for_a_real_process` | `def test_run_process_reports_failure_for_a_real_process(tmp_path)` |  |
| `test_run_process_times_out` | `def test_run_process_times_out(tmp_path)` |  |
| `asyncio_run` | `def asyncio_run(coro)` | Run a coroutine in a plain sync test |
| `test_tool_status_reports_installed_tool` | `def test_tool_status_reports_installed_tool(monkeypatch)` |  |
| `test_tool_status_reports_absent_tool` | `def test_tool_status_reports_absent_tool(monkeypatch)` |  |
| `test_tool_status_never_raises` | `def test_tool_status_never_raises(monkeypatch)` |  |
| `test_list_tools_flag_prints_status` | `def test_list_tools_flag_prints_status(capsys)` |  |
| `test_templates_present_accepts_directory_layout` | `def test_templates_present_accepts_directory_layout(tmp_path, monkeypatch)` | Templates live one level down; a top level without .yaml must count |
| `test_templates_present_false_when_dir_missing` | `def test_templates_present_false_when_dir_missing(tmp_path, monkeypatch)` |  |
| `test_error_events_are_not_turned_into_findings` | `def test_error_events_are_not_turned_into_findings()` |  |
| `test_count_nuclei_errors_counts_only_error_events` | `def test_count_nuclei_errors_counts_only_error_events()` |  |
| `test_notice_surfaces_error_count` | `def test_notice_surfaces_error_count()` |  |
| `test_disagreement_flagged_when_nuclei_matches_nothing` | `def test_disagreement_flagged_when_nuclei_matches_nothing()` |  |
| `test_disagreement_is_inconclusive_when_nuclei_errored` | `def test_disagreement_is_inconclusive_when_nuclei_errored()` |  |
| `test_no_disagreement_flagged_on_a_clean_miss_without_native_hits` | `def test_no_disagreement_flagged_on_a_clean_miss_without_native_hits()` |  |
| `test_no_disagreement_flagged_when_nuclei_found_something` | `def test_no_disagreement_flagged_when_nuclei_found_something()` |  |
| `test_dalfox_exit2_with_empty_envelope_is_executed_unreachable` | `def test_dalfox_exit2_with_empty_envelope_is_executed_unreachable(monkeypatch)` |  |
| `test_dalfox_exit2_without_envelope_stays_failed` | `def test_dalfox_exit2_without_envelope_stays_failed(monkeypatch)` |  |
| `test_dalfox_notice_unreachable_is_info_not_alarm` | `def test_dalfox_notice_unreachable_is_info_not_alarm()` |  |
| `test_dalfox_exit1_empty_without_envelope_is_failed` | `def test_dalfox_exit1_empty_without_envelope_is_failed(monkeypatch)` |  |
| `test_dalfox_exit1_r_only_envelope_is_clean_miss` | `def test_dalfox_exit1_r_only_envelope_is_clean_miss(monkeypatch)` |  |
| `test_dalfox_exit1_r_only_envelope_with_stderr_warning_stays_clean` | `def test_dalfox_exit1_r_only_envelope_with_stderr_warning_stays_clean(monkeypatch)` |  |
| `test_dalfox_exit1_with_stderr_stays_failed` | `def test_dalfox_exit1_with_stderr_stays_failed(monkeypatch)` |  |
| `test_dalfox_timeout_is_failed_with_target_and_info_tone` | `def test_dalfox_timeout_is_failed_with_target_and_info_tone(monkeypatch)` |  |
| `test_quick_reachable_true_on_200` | `def test_quick_reachable_true_on_200()` |  |
| `test_quick_reachable_false_on_connection_error` | `def test_quick_reachable_false_on_connection_error()` |  |
