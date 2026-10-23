<!-- GENERATED FILE - DO NOT EDIT BY HAND.
     Regenerate: python scripts/gen_module_docs.py
     Verify:     python scripts/gen_module_docs.py --check -->

# `tests/test_external_tools.py`

> Tests for sqlmap/dalfox/wafw00f/httpx adapters + CISA KEV enrichment Everything runs against fakes: no binary is executed and no network is touched.  The contract under test is the same as the nuclei adapter clean ...

| Stat | Value |
|---|---|
| Source | `tests/test_external_tools.py` |
| Lines | 636 (478 non-blank) |
| SHA-256 | `ce88deeec394f858451746439a597f6b6620808699e4c5b21af5828411ce8ef7` |
| Classes | 0 |
| Module functions | 42 |
| Public methods | 0 |

## Athena-internal imports

- `athena`
- `modules`

## Module functions

| Function | Signature | Summary |
|---|---|---|
| `asyncio_run` | `def asyncio_run(coro)` |  |
| `test_sqlmap_parses_injectable_parameter` | `def test_sqlmap_parses_injectable_parameter()` |  |
| `test_sqlmap_clean_miss_is_no_findings` | `def test_sqlmap_clean_miss_is_no_findings()` |  |
| `test_sqlmap_chatter_without_parameter_is_not_evidence` | `def test_sqlmap_chatter_without_parameter_is_not_evidence()` |  |
| `test_sqlmap_missing_binary_is_structured_skip` | `def test_sqlmap_missing_binary_is_structured_skip(monkeypatch)` |  |
| `test_sqlmap_disabled_flag` | `def test_sqlmap_disabled_flag(monkeypatch)` |  |
| `test_sqlmap_executes_and_reports` | `def test_sqlmap_executes_and_reports(monkeypatch)` |  |
| `test_sqlmap_candidate_urls_prefers_query_strings` | `def test_sqlmap_candidate_urls_prefers_query_strings()` |  |
| `test_sqlmap_broken_launch_is_unavailable_with_reinstall_hint` | `def test_sqlmap_broken_launch_is_unavailable_with_reinstall_hint(monkeypatch)` |  |
| `test_sqlmap_timeout_stays_failed` | `def test_sqlmap_timeout_stays_failed(monkeypatch)` |  |
| `test_dalfox_keeps_verified_only` | `def test_dalfox_keeps_verified_only()` |  |
| `test_dalfox_empty_is_clean` | `def test_dalfox_empty_is_clean()` |  |
| `test_dalfox_missing_binary_is_structured_skip` | `def test_dalfox_missing_binary_is_structured_skip(monkeypatch)` |  |
| `test_dalfox_exit_1_with_findings_is_executed` | `def test_dalfox_exit_1_with_findings_is_executed(monkeypatch)` |  |
| `test_wafw00f_text_detects_waf` | `def test_wafw00f_text_detects_waf()` |  |
| `test_wafw00f_text_clean_miss` | `def test_wafw00f_text_clean_miss()` |  |
| `test_wafw00f_detection_is_info_not_vuln` | `def test_wafw00f_detection_is_info_not_vuln(monkeypatch)` |  |
| `test_wafw00f_no_waf_is_executed_clean_miss` | `def test_wafw00f_no_waf_is_executed_clean_miss(monkeypatch)` |  |
| `test_httpx_parses_host_records` | `def test_httpx_parses_host_records()` |  |
| `test_httpx_never_returns_vuln_findings` | `def test_httpx_never_returns_vuln_findings(monkeypatch)` |  |
| `test_httpx_old_binary_falls_back` | `def test_httpx_old_binary_falls_back(monkeypatch)` |  |
| `test_missing_tool_notice_names_flag` | `def test_missing_tool_notice_names_flag(tool)` |  |
| `test_tool_status_supports_new_tools` | `def test_tool_status_supports_new_tools(monkeypatch)` |  |
| `test_supported_tools_excludes_ffuf` | `def test_supported_tools_excludes_ffuf()` |  |
| `test_httpx_python_package_collision_is_not_mistaken_for_pd` | `def test_httpx_python_package_collision_is_not_mistaken_for_pd(monkeypatch)` |  |
| `test_cli_skip_flags_default_off` | `def test_cli_skip_flags_default_off(monkeypatch)` |  |
| `test_extended_tools_degrade_cleanly_when_nothing_installed` | `def test_extended_tools_degrade_cleanly_when_nothing_installed(monkeypatch, capsys)` |  |
| `test_extended_tools_respect_skip_flags` | `def test_extended_tools_respect_skip_flags(monkeypatch)` |  |
| `test_httpx_enrichment_adds_unseen_tech` | `def test_httpx_enrichment_adds_unseen_tech()` |  |
| `test_httpx_enrichment_never_raises` | `def test_httpx_enrichment_never_raises()` |  |
| `test_html_renders_new_tool_rows` | `def test_html_renders_new_tool_rows()` |  |
| `test_kev_index_and_exact_match` | `def test_kev_index_and_exact_match()` |  |
| `test_kev_annotate_flags_matching_cves` | `def test_kev_annotate_flags_matching_cves()` |  |
| `test_kev_offline_returns_empty_catalog` | `def test_kev_offline_returns_empty_catalog(monkeypatch, tmp_path)` |  |
| `test_extended_tools_skip_fanout_when_target_unreachable` | `def test_extended_tools_skip_fanout_when_target_unreachable(monkeypatch, capsys)` |  |
| `test_dalfox_skips_host_after_timeout` | `def test_dalfox_skips_host_after_timeout(monkeypatch, capsys)` | One tarpit host burns a single timeout, not one per URL |
| `test_dalfox_console_stays_compact_on_mixed_outcomes` | `def test_dalfox_console_stays_compact_on_mixed_outcomes(monkeypatch, capsys)` | Nine probes print a handful of lines; the report keeps all nine |
| `test_sqlmap_prefers_direct_entry_over_cmd_shim` | `def test_sqlmap_prefers_direct_entry_over_cmd_shim(monkeypatch)` |  |
| `test_sqlmap_stdout_launch_marker_is_unavailable` | `def test_sqlmap_stdout_launch_marker_is_unavailable(monkeypatch)` |  |
| `test_launch_markers_shared_across_tools` | `def test_launch_markers_shared_across_tools(monkeypatch)` |  |
| `test_timeout_notices_are_info_tone_not_alarm` | `def test_timeout_notices_are_info_tone_not_alarm()` |  |
| `test_dalfox_circuit_breaker_after_two_timeouts` | `def test_dalfox_circuit_breaker_after_two_timeouts(monkeypatch, capsys)` | Two timeouts anywhere stop the rest of the fan-out (recorded) |
