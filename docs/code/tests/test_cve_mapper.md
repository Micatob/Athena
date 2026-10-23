<!-- GENERATED FILE - DO NOT EDIT BY HAND.
     Regenerate: python scripts/gen_module_docs.py
     Verify:     python scripts/gen_module_docs.py --check -->

# `tests/test_cve_mapper.py`

> tests/test_cve_mapper.py — CVE/NVD regression suite Pins the 2026-10-19 CVE fix wave so none of it can silently regress:

| Stat | Value |
|---|---|
| Source | `tests/test_cve_mapper.py` |
| Lines | 365 (245 non-blank) |
| SHA-256 | `258646113999743f23ab2df771392c113f19cc560e3b78c6b9d2975716762f52` |
| Classes | 7 |
| Module functions | 0 |
| Public methods | 25 |

## Athena-internal imports

- `modules.cve_mapper`
- `modules.reporting`

## Classes

### `_FakeResp` (line 51)

Mimics urllib's response object, recording whether it was closed.

| Method | Signature | Summary |
|---|---|---|
| `getcode` | `def getcode(self)` |  |
| `read` | `def read(self)` |  |

### `TestAlreadyFixedBoundary` (line 91)

| Method | Signature | Summary |
|---|---|---|
| `test_boundary` | `def test_boundary(self, desc, version, expect)` |  |

### `TestSplitNameVersion` (line 117)

| Method | Signature | Summary |
|---|---|---|
| `test_split` | `def test_split(self, name, version, expect)` |  |
| `test_product_key_resolves_in_cpe_map` | `def test_product_key_resolves_in_cpe_map(self)` | The whole point of bug 2: the key must hit CPE_MAP. |

### `TestVersionRangeMatching` (line 150)

| Method | Signature | Summary |
|---|---|---|
| `test_range_covers` | `def test_range_covers(self, bounds, version, expect)` |  |
| `test_prefix_target_stays_affected` | `def test_prefix_target_stays_affected(self)` | 2.4.5 must stay affected by a '<2.4.52' advisory (bugs 1 + 5). |
| `test_patched_target_excluded` | `def test_patched_target_excluded(self)` |  |
| `test_no_evidence_is_inconclusive` | `def test_no_evidence_is_inconclusive(self)` |  |
| `test_non_vulnerable_entry_ignored` | `def test_non_vulnerable_entry_ignored(self)` |  |
| `test_should_drop_only_on_positive_evidence` | `def test_should_drop_only_on_positive_evidence(self)` |  |

### `TestCuratedDbIntegrity` (line 230)

| Method | Signature | Summary |
|---|---|---|
| `test_wrong_product_entries_absent_from_cve_mapper` | `def test_wrong_product_entries_absent_from_cve_mapper(self, prod, ver, cve)` |  |
| `test_wrong_product_entries_absent_from_reporting` | `def test_wrong_product_entries_absent_from_reporting(self, prod, ver, cve)` | reporting keeps a second curated DB inside _get_curated_cve. |
| `test_every_curated_id_is_well_formed` | `def test_every_curated_id_is_well_formed(self)` |  |
| `test_curated_entry_shape` | `def test_curated_entry_shape(self)` | Each entry is (cve_id, description, score, has_exploit). |

### `TestSharedNvdGate` (line 270)

| Method | Signature | Summary |
|---|---|---|
| `test_fresh_gate_needs_no_wait` | `def test_fresh_gate_needs_no_wait(self)` |  |
| `test_stamp_enforces_anonymous_budget` | `def test_stamp_enforces_anonymous_budget(self)` |  |
| `test_keyed_budget_is_faster` | `def test_keyed_budget_is_faster(self, monkeypatch)` |  |
| `test_unkeyed_budget_is_slow` | `def test_unkeyed_budget_is_slow(self, monkeypatch)` |  |
| `test_fetch_sync_injects_api_key` | `def test_fetch_sync_injects_api_key(self, monkeypatch)` |  |
| `test_fetch_sync_uses_shared_gate_and_stamp` | `def test_fetch_sync_uses_shared_gate_and_stamp(self, monkeypatch)` | A sync fetch must move the SAME gate _nvd_get reads (bug 3). |
| `test_report_path_delegates_to_shared_client` | `def test_report_path_delegates_to_shared_client(self, monkeypatch)` | _query_nvd_api_sync must not keep its own private NVD client. |

### `TestResponsesClosed` (line 338)

| Method | Signature | Summary |
|---|---|---|
| `test_sync_client_closes_response` | `def test_sync_client_closes_response(self, monkeypatch)` |  |
| `test_sync_client_timeout_raised_to_20s` | `def test_sync_client_timeout_raised_to_20s(self, monkeypatch)` |  |
| `test_async_client_closes_response` | `def test_async_client_closes_response(self, monkeypatch)` |  |
