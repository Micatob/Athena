<!-- GENERATED FILE - DO NOT EDIT BY HAND.
     Regenerate: python scripts/gen_module_docs.py
     Verify:     python scripts/gen_module_docs.py --check -->

# `tests/test_verification.py`

> Prompt A criteria 2-3: timing + OOB verification units All transports are stubbed or faked - no real network, no waiting on the 60s OOB window (the fake collector answers polls immediately)

| Stat | Value |
|---|---|
| Source | `tests/test_verification.py` |
| Lines | 199 (134 non-blank) |
| SHA-256 | `c21e9cc9afd99684a83aad5f7276737033c830bd756a4aee59cf954c436c4e57` |
| Classes | 3 |
| Module functions | 0 |
| Public methods | 15 |

## Athena-internal imports

- `modules.verification.oob`
- `modules.verification.timing`

## Classes

### `TestTimingVerification` (line 26)

| Method | Signature | Summary |
|---|---|---|
| `test_confirmed_timing_with_mocked_http` | `async def test_confirmed_timing_with_mocked_http(self)` | Benign ~200ms, payload ~800ms -> confirmed_timing (criterion 2) |
| `test_noise_yields_inconclusive_timing` | `async def test_noise_yields_inconclusive_timing(self)` | Both ~200ms -> inconclusive_timing, never confirmed (criterion 2) |
| `test_failed_baseline_is_inconclusive` | `async def test_failed_baseline_is_inconclusive(self)` |  |
| `test_explicit_config_is_honoured` | `async def test_explicit_config_is_honoured(self)` |  |
| `test_blocked_benign_probe_aborts_with_skipped_waf` | `async def test_blocked_benign_probe_aborts_with_skipped_waf(self)` |  |

### `_FakeCollector` (line 94)

**Bases:** `OOBCollector`

| Method | Signature | Summary |
|---|---|---|
| `available` | `def available(self)` |  |
| `start` | `async def start(self)` |  |
| `stop` | `async def stop(self)` |  |
| `callback_url` | `def callback_url(self, token)` |  |
| `poll` | `async def poll(self, token, timeout, interval=5.0)` |  |

### `TestOOBVerification` (line 120)

| Method | Signature | Summary |
|---|---|---|
| `test_callback_received_confirms_oob` | `async def test_callback_received_confirms_oob(self, monkeypatch)` | Fake collector sees the callback -> confirmed_oob (criterion 3) |
| `test_no_callback_is_inconclusive_oob` | `async def test_no_callback_is_inconclusive_oob(self, monkeypatch)` | Probe delivered, nothing calls back -> inconclusive_oob |
| `test_undelivered_probe_skips_the_wait_window` | `async def test_undelivered_probe_skips_the_wait_window(self, monkeypatch)` | inject False means the probe never got through: no polling |
| `test_delivery_failure_falls_through_to_next_channel` | `async def test_delivery_failure_falls_through_to_next_channel(self, monkeypatch)` | A dead first channel must not block a working second one |
| `test_no_collector_is_skipped` | `async def test_no_collector_is_skipped(self, monkeypatch)` |  |
