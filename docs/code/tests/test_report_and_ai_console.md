<!-- GENERATED FILE - DO NOT EDIT BY HAND.
     Regenerate: python scripts/gen_module_docs.py
     Verify:     python scripts/gen_module_docs.py --check -->

# `tests/test_report_and_ai_console.py`

> tests/test_report_and_ai_console.py – console truthfulness + report records Follow-up fixes from the first live end-to-end run:

| Stat | Value |
|---|---|
| Source | `tests/test_report_and_ai_console.py` |
| Lines | 395 (306 non-blank) |
| SHA-256 | `915480d4383fe27122df3fdf55a0f4dee9b5b6ec3eb0f797d28d8e832990fa15` |
| Classes | 6 |
| Module functions | 0 |
| Public methods | 25 |

## Athena-internal imports

- `athena`
- `modules`
- `modules.ai_integration`
- `modules.reporting`

## Classes

### `TestConsoleTruthfulness` (line 47)

| Method | Signature | Summary |
|---|---|---|
| `test_filter_notice_says_excluded_not_deleted` | `def test_filter_notice_says_excluded_not_deleted(self)` |  |
| `test_filter_notice_never_claims_reclassification` | `def test_filter_notice_never_claims_reclassification(self)` |  |
| `test_degraded_notice_counts_failures` | `def test_degraded_notice_counts_failures(self)` |  |
| `test_notices_are_single_console_lines` | `def test_notices_are_single_console_lines(self)` |  |
| `test_degraded_notice_breaks_down_providers` | `def test_degraded_notice_breaks_down_providers(self)` |  |
| `test_degraded_notice_without_breakdown_is_legacy_string` | `def test_degraded_notice_without_breakdown_is_legacy_string(self)` |  |
| `test_print_ai_degraded_passes_breakdown` | `def test_print_ai_degraded_passes_breakdown(self, capsys)` |  |
| `test_degraded_notice_printed_for_failed_analysis` | `def test_degraded_notice_printed_for_failed_analysis(self, capsys)` |  |
| `test_no_notice_without_failures` | `def test_no_notice_without_failures(self, capsys)` |  |
| `test_run_ai_analysis_surfaces_failures_from_any_engine` | `async def test_run_ai_analysis_surfaces_failures_from_any_engine(self, monkeypatch)` | The pass that fails may be a per-provider triage engine, not the main analysis engine - the notice must still fire. |

### `TestTerminalHidesFalsePositives` (line 148)

Operator rule: no FP rows in the terminal, from any source.

| Method | Signature | Summary |
|---|---|---|
| `test_fp_findings_hidden_from_terminal_kept_in_report` | `async def test_fp_findings_hidden_from_terminal_kept_in_report(self, monkeypatch, capsys)` |  |

### `TestProviderFailureCounter` (line 220)

| Method | Signature | Summary |
|---|---|---|
| `test_failed_call_is_counted` | `async def test_failed_call_is_counted(self, monkeypatch)` |  |
| `test_successful_call_does_not_count` | `async def test_successful_call_does_not_count(self, monkeypatch)` |  |
| `test_failures_accumulate_across_calls` | `async def test_failures_accumulate_across_calls(self, monkeypatch)` |  |
| `test_failures_from_other_engines_are_counted` | `async def test_failures_from_other_engines_are_counted(self, monkeypatch)` | ensemble_triage builds one engine per provider - the CLI notice must see their failures too, not just the main analysis engine's. |

### `TestModelScoping` (line 284)

ATHENA_AI_MODEL is provider-specific; sending a Groq model id to the Gemini endpoint 404s and used to disable every failover attempt.

| Method | Signature | Summary |
|---|---|---|
| `test_global_model_only_applies_to_primary` | `def test_global_model_only_applies_to_primary(self, monkeypatch)` |  |
| `test_per_provider_override_wins` | `def test_per_provider_override_wins(self, monkeypatch)` |  |
| `test_fallback_hop_gets_its_own_model` | `def test_fallback_hop_gets_its_own_model(self, monkeypatch)` |  |
| `test_groq_default_is_a_live_model_id` | `def test_groq_default_is_a_live_model_id(self)` |  |

### `TestReportRegistry` (line 317)

| Method | Signature | Summary |
|---|---|---|
| `test_entries_are_machine_readable` | `def test_entries_are_machine_readable(self)` |  |
| `test_verification_state_is_exposed` | `def test_verification_state_is_exposed(self)` |  |
| `test_missing_confidence_is_not_fabricated` | `def test_missing_confidence_is_not_fabricated(self)` |  |
| `test_ids_are_unique` | `def test_ids_are_unique(self)` |  |

### `TestPdfSkipIsVisible` (line 373)

| Method | Signature | Summary |
|---|---|---|
| `test_skipped_pdf_is_printed` | `def test_skipped_pdf_is_printed(self, capsys, monkeypatch, tmp_path)` |  |
| `test_generated_pdf_is_announced` | `def test_generated_pdf_is_announced(self, capsys, monkeypatch, tmp_path)` |  |
