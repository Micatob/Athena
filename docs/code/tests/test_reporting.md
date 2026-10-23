<!-- GENERATED FILE - DO NOT EDIT BY HAND.
     Regenerate: python scripts/gen_module_docs.py
     Verify:     python scripts/gen_module_docs.py --check -->

# `tests/test_reporting.py`

> tests/test_reporting.py – Consolidated report generation Covers: * Phase results (bruteforce / enumeration / CVE / AI) reaching the JSON report instead of being silently dropped * Finding-cap transparency (raw vs unique ...

| Stat | Value |
|---|---|
| Source | `tests/test_reporting.py` |
| Lines | 465 (393 non-blank) |
| SHA-256 | `b987c649ad9cedc2856a08565730710b55a4bba87cf1b11bb6be27b816a836b1` |
| Classes | 6 |
| Module functions | 0 |
| Public methods | 28 |

## Athena-internal imports

- `athena`
- `modules.ai_integration`
- `modules.protocol_scanner`
- `modules.reporting`
- `modules.scan_store`

## Classes

### `TestReportConsolidation` (line 117)

| Method | Signature | Summary |
|---|---|---|
| `test_phase_sections_are_included` | `def test_phase_sections_are_included(self)` |  |
| `test_discovery_keeps_admin_panels_and_login_forms` | `def test_discovery_keeps_admin_panels_and_login_forms(self)` |  |
| `test_missing_phase_data_yields_empty_sections` | `def test_missing_phase_data_yields_empty_sections(self)` |  |

### `TestFindingCapTransparency` (line 156)

| Method | Signature | Summary |
|---|---|---|
| `test_truncation_is_reported_not_silent` | `def test_truncation_is_reported_not_silent(self)` |  |
| `test_no_truncation_flag_under_the_cap` | `def test_no_truncation_flag_under_the_cap(self)` |  |
| `test_dedup_does_not_mutate_input` | `def test_dedup_does_not_mutate_input(self)` |  |

### `TestHtmlConsolidation` (line 183)

| Method | Signature | Summary |
|---|---|---|
| `html` | `def html(self)` |  |
| `test_credential_section_rendered` | `def test_credential_section_rendered(self, html)` |  |
| `test_service_and_cve_sections_rendered` | `def test_service_and_cve_sections_rendered(self, html)` |  |
| `test_admin_panel_and_ai_sections_rendered` | `def test_admin_panel_and_ai_sections_rendered(self, html)` |  |
| `test_flagged_fp_list_not_rendered_in_html` | `def test_flagged_fp_list_not_rendered_in_html(self, html)` |  |
| `test_flagged_fp_audit_survives_in_json` | `def test_flagged_fp_audit_survives_in_json(self)` |  |
| `test_truncation_banner_rendered` | `def test_truncation_banner_rendered(self, html)` |  |

### `TestRunAIAnalysisConsolidation` (line 222)

| Method | Signature | Summary |
|---|---|---|
| `test_raw_detections_are_consolidated` | `async def test_raw_detections_are_consolidated(self, monkeypatch, capsys)` |  |
| `test_ai_header_shows_provider_chain` | `async def test_ai_header_shows_provider_chain(self, monkeypatch, capsys)` |  |

### `TestReportHardening` (line 303)

| Method | Signature | Summary |
|---|---|---|
| `test_severity_counts_are_case_insensitive` | `def test_severity_counts_are_case_insensitive(self)` |  |
| `test_findings_registry_falls_back_to_scan_findings` | `def test_findings_registry_falls_back_to_scan_findings(self)` |  |
| `test_registry_prefers_explicit_findings` | `def test_registry_prefers_explicit_findings(self)` |  |
| `test_web_logins_found_counts_successes_only` | `def test_web_logins_found_counts_successes_only(self)` |  |
| `test_generator_exposes_logger_for_pdf_fallback` | `def test_generator_exposes_logger_for_pdf_fallback(self, tmp_path)` |  |

### `TestSarifExport` (line 358)

| Method | Signature | Summary |
|---|---|---|
| `test_sarif_envelope` | `def test_sarif_envelope(self)` |  |
| `test_sarif_severity_mapping` | `def test_sarif_severity_mapping(self)` |  |
| `test_sarif_rule_ids_stable_and_deduped` | `def test_sarif_rule_ids_stable_and_deduped(self)` |  |
| `test_false_positive_marked_findings_excluded` | `def test_false_positive_marked_findings_excluded(self)` |  |
| `test_sarif_drops_non_dicts_and_missing_url` | `def test_sarif_drops_non_dicts_and_missing_url(self)` |  |
| `test_sarif_carries_verification` | `def test_sarif_carries_verification(self)` |  |
| `test_export_to_sarif_writes_file` | `def test_export_to_sarif_writes_file(self, tmp_path)` |  |
| `test_history_export_sarif` | `def test_history_export_sarif(self, tmp_path, monkeypatch)` |  |
