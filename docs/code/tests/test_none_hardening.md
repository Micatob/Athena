<!-- GENERATED FILE - DO NOT EDIT BY HAND.
     Regenerate: python scripts/gen_module_docs.py
     Verify:     python scripts/gen_module_docs.py --check -->

# `tests/test_none_hardening.py`

> A None anywhere in the findings pipeline must never crash a scan Regression tests for the `[!] Fatal error: 'NoneType' object has no attribute 'get'` that killed a live run in `generate_report`'s ...

| Stat | Value |
|---|---|
| Source | `tests/test_none_hardening.py` |
| Lines | 211 (170 non-blank) |
| SHA-256 | `a8fdeaf01a0e7485294cddbb9aa7eb230fc45e18ebebcdc2ee486aae1985bade` |
| Classes | 2 |
| Module functions | 9 |
| Public methods | 3 |

## Athena-internal imports

- `athena`
- `modules.exploitation_runner`
- `modules.reporting`

## Classes

### `_AllowEngagement` (line 72)

| Method | Signature | Summary |
|---|---|---|
| `can_use` | `def can_use(self, technique, target)` |  |

### `_TimeoutModule` (line 77)

| Method | Signature | Summary |
|---|---|---|
| `exploit_vulnerability` | `async def exploit_vulnerability(self, finding)` |  |
| `close` | `async def close(self)` |  |

## Module functions

| Function | Signature | Summary |
|---|---|---|
| `test_dedup_drops_none` | `def test_dedup_drops_none()` |  |
| `test_recommendations_skip_none` | `def test_recommendations_skip_none()` |  |
| `test_details_skip_none` | `def test_details_skip_none()` |  |
| `test_comprehensive_report_with_none` | `def test_comprehensive_report_with_none()` |  |
| `test_csv_export_skips_none` | `def test_csv_export_skips_none(tmp_path)` |  |
| `test_runner_with_none_findings_and_timeouts` | `def test_runner_with_none_findings_and_timeouts()` |  |
| `test_auto_exploitation_skips_unreachable_host` | `def test_auto_exploitation_skips_unreachable_host(monkeypatch, capsys)` |  |
| `test_attempts_loop_survives_none_attempt` | `def test_attempts_loop_survives_none_attempt(monkeypatch, capsys)` |  |
| `test_ogitech_report_crash_repro` | `def test_ogitech_report_crash_repro()` | 2026-10-12 ogitech.edu.ng: Fatal error after exploitation loop Mixed None entries across discovery/techs/exploitation/external-tools must never kill generate_comprehensive_report or the HTML renderer |
