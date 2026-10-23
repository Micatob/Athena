<!-- GENERATED FILE - DO NOT EDIT BY HAND.
     Regenerate: python scripts/gen_module_docs.py
     Verify:     python scripts/gen_module_docs.py --check -->

# `tests/test_light_recon.py`

> tests/test_light_recon.py – Phase B light recon + crt.sh subdomains From the live report review:

| Stat | Value |
|---|---|
| Source | `tests/test_light_recon.py` |
| Lines | 351 (264 non-blank) |
| SHA-256 | `2a3df5642962dd521f642701d06b09bb259b9698436f46b757dd0487d6618af9` |
| Classes | 7 |
| Module functions | 3 |
| Public methods | 22 |

## Athena-internal imports

- `athena`
- `modules.auth_session`
- `modules.discovery`

## Classes

### `_FakeResponse` (line 32)

| Method | Signature | Summary |
|---|---|---|
| `json` | `async def json(self, content_type=None)` |  |
| `text` | `async def text(self)` |  |

### `_AsyncCtx` (line 44)

| Method | Signature | Summary |
|---|---|---|

### `_FakeSession` (line 58)

Only implements what the code paths under test touch.

| Method | Signature | Summary |
|---|---|---|
| `get` | `def get(self, *args, **kwargs)` |  |
| `head` | `def head(self, *args, **kwargs)` |  |
| `close` | `async def close(self)` |  |

### `TestStageSelection` (line 91)

| Method | Signature | Summary |
|---|---|---|
| `test_only_requested_stages_run` | `def test_only_requested_stages_run(self, monkeypatch)` |  |
| `test_default_runs_every_stage` | `def test_default_runs_every_stage(self, monkeypatch)` |  |
| `test_skipping_a_stage_does_not_shift_other_results` | `def test_skipping_a_stage_does_not_shift_other_results(self, monkeypatch)` | The old index-based mapping (results[2], results[5], ...) broke the moment a stage was omitted. |
| `test_unknown_stage_is_ignored_not_fatal` | `def test_unknown_stage_is_ignored_not_fatal(self, monkeypatch)` |  |
| `test_failed_stage_yields_default_not_crash` | `def test_failed_stage_yields_default_not_crash(self, monkeypatch)` |  |
| `test_light_stages_exist_and_are_a_subset` | `def test_light_stages_exist_and_are_a_subset(self)` |  |

### `TestCrtShSource` (line 192)

| Method | Signature | Summary |
|---|---|---|
| `test_parses_names_and_drops_foreign_hosts` | `def test_parses_names_and_drops_foreign_hosts(self, monkeypatch)` |  |
| `test_non_200_returns_empty` | `def test_non_200_returns_empty(self, monkeypatch)` |  |
| `test_network_failure_is_non_fatal` | `def test_network_failure_is_non_fatal(self, monkeypatch)` |  |
| `test_malformed_payload_returns_empty` | `def test_malformed_payload_returns_empty(self, monkeypatch)` |  |
| `test_ct_names_are_merged_into_the_wordlist_pass` | `def test_ct_names_are_merged_into_the_wordlist_pass(self, monkeypatch)` |  |

### `TestScannerTargetHandOff` (line 239)

| Method | Signature | Summary |
|---|---|---|
| `test_empty_discovery_falls_back_to_bare_target` | `def test_empty_discovery_falls_back_to_bare_target(self)` |  |
| `test_collects_crawl_admin_and_wellknown_urls` | `def test_collects_crawl_admin_and_wellknown_urls(self)` |  |
| `test_non_string_entries_are_ignored` | `def test_non_string_entries_are_ignored(self)` |  |

### `TestRunDiscoveryPassesStages` (line 259)

| Method | Signature | Summary |
|---|---|---|
| `test_stages_are_forwarded` | `def test_stages_are_forwarded(self, monkeypatch)` |  |
| `test_default_is_full_discovery` | `def test_default_is_full_discovery(self, monkeypatch)` |  |
| `test_auth_context_is_forwarded` | `def test_auth_context_is_forwarded(self, monkeypatch)` |  |

## Module functions

| Function | Signature | Summary |
|---|---|---|
| `test_discovery_health_flags_an_empty_inventory` | `def test_discovery_health_flags_an_empty_inventory()` |  |
| `test_discovery_health_is_ok_when_anything_was_found` | `def test_discovery_health_is_ok_when_anything_was_found()` |  |
| `test_discovery_health_handles_none` | `def test_discovery_health_handles_none()` |  |
