<!-- GENERATED FILE - DO NOT EDIT BY HAND.
     Regenerate: python scripts/gen_module_docs.py
     Verify:     python scripts/gen_module_docs.py --check -->

# `tests/test_false_positive_hardening.py`

> tests/test_false_positive_hardening.py – evidence required, not hope Regression cover for the false positives produced by a live scan:

| Stat | Value |
|---|---|
| Source | `tests/test_false_positive_hardening.py` |
| Lines | 491 (336 non-blank) |
| SHA-256 | `90a1fde46d20afa8586f713b2620c568fc2691b3e0b5ab71d9fc4fa8c8b1fa69` |
| Classes | 7 |
| Module functions | 3 |
| Public methods | 28 |

## Athena-internal imports

- `athena`
- `modules.engagement`
- `modules.exploitation_runner`
- `modules.reporting`
- `modules.timing_probe`
- `modules.vulnerability_scanner`

## Classes

### `_Resp` (line 62)

| Method | Signature | Summary |
|---|---|---|
| `text` | `async def text(self)` |  |
| `read` | `async def read(self)` |  |

### `_FakeSession` (line 88)

Stand-in for aiohttp.ClientSession (request/get -> async CM).

| Method | Signature | Summary |
|---|---|---|
| `request` | `def request(self, method, url, **kwargs)` |  |
| `get` | `def get(self, url, **kwargs)` |  |

### `TestTimingProbe` (line 110)

| Method | Signature | Summary |
|---|---|---|
| `test_noisy_baseline_is_not_measurable` | `async def test_noisy_baseline_is_not_measurable(self)` | The live host: 2.5s / 4.4s / 14.7s for the same benign URL. |
| `test_failed_baseline_sample_is_not_measurable` | `async def test_failed_baseline_sample_is_not_measurable(self)` |  |
| `test_stable_baseline_is_measured` | `async def test_stable_baseline_is_measured(self)` |  |
| `test_scaling_delay_is_evidence` | `async def test_scaling_delay_is_evidence(self)` |  |
| `test_delay_that_does_not_scale_is_rejected` | `async def test_delay_that_does_not_scale_is_rejected(self)` | 12s for both sleeps is a slow host, not an injected one. |
| `test_delay_below_baseline_margin_is_rejected` | `async def test_delay_below_baseline_margin_is_rejected(self)` |  |
| `test_verify_sleep_delay_measures_its_own_baseline` | `async def test_verify_sleep_delay_measures_its_own_baseline(self)` |  |
| `test_format_delay_evidence_is_readable` | `async def test_format_delay_evidence_is_readable(self)` |  |

### `TestScannerTimingRegression` (line 169)

| Method | Signature | Summary |
|---|---|---|
| `test_slow_host_does_not_confirm_sqli` | `async def test_slow_host_does_not_confirm_sqli(self, monkeypatch)` | Regression: 7.5s on a host whose baseline itself hit 14.7s. |
| `test_scaling_delay_confirms_sqli` | `async def test_scaling_delay_confirms_sqli(self, monkeypatch)` |  |
| `test_slow_host_does_not_confirm_command_injection` | `async def test_slow_host_does_not_confirm_command_injection(self, monkeypatch)` |  |

### `TestErrorPageGating` (line 221)

| Method | Signature | Summary |
|---|---|---|
| `test_xss_not_confirmed_on_error_page` | `async def test_xss_not_confirmed_on_error_page(self, monkeypatch)` | A 406 that echoes the URL is still an error document. |
| `test_xss_confirmed_on_real_reflection` | `async def test_xss_confirmed_on_real_reflection(self, monkeypatch)` |  |
| `test_ssti_needs_an_evaluated_expression` | `async def test_ssti_needs_an_evaluated_expression(self, monkeypatch)` |  |
| `test_xpath_ignores_a_large_but_unchanged_page` | `async def test_xpath_ignores_a_large_but_unchanged_page(self, monkeypatch)` |  |

### `TestMethodAndCacheEvidence` (line 315)

| Method | Signature | Summary |
|---|---|---|
| `test_error_responses_are_not_accepted_methods` | `async def test_error_responses_are_not_accepted_methods(self, monkeypatch)` |  |
| `test_accepted_put_is_reported` | `async def test_accepted_put_is_reported(self, monkeypatch)` |  |
| `test_options_only_flagged_when_write_method_advertised` | `async def test_options_only_flagged_when_write_method_advertised(self, monkeypatch)` |  |
| `test_cache_poisoning_requires_a_distinct_marker` | `async def test_cache_poisoning_requires_a_distinct_marker(self, monkeypatch)` | Regression: X-Forwarded-Scheme 'http' matched every HTML page. |
| `test_cache_poisoning_detects_reflected_host` | `async def test_cache_poisoning_detects_reflected_host(self, monkeypatch)` |  |

### `TestAttemptDetailAndReport` (line 414)

| Method | Signature | Summary |
|---|---|---|
| `test_inconclusive_attempt_explains_itself` | `async def test_inconclusive_attempt_explains_itself(self)` |  |
| `test_confirmed_attempt_carries_the_handler_description` | `async def test_confirmed_attempt_carries_the_handler_description(self)` |  |
| `test_html_report_renders_the_automated_exploitation_section` | `async def test_html_report_renders_the_automated_exploitation_section(self)` |  |
| `test_html_report_states_when_nothing_was_retested` | `async def test_html_report_states_when_nothing_was_retested(self)` |  |

## Module functions

| Function | Signature | Summary |
|---|---|---|
| `seq` | `def seq(values)` | Async sample function returning each value in turn. |
| `const` | `def const(value)` |  |
| `make_scanner` | `def make_scanner() -> VulnerabilityScanner` |  |
