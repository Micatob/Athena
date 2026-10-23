<!-- GENERATED FILE - DO NOT EDIT BY HAND.
     Regenerate: python scripts/gen_module_docs.py
     Verify:     python scripts/gen_module_docs.py --check -->

# `tests/test_scan_store.py`

> Prompt C: SQLite history + durable queue units (tmp DB, no server).

| Stat | Value |
|---|---|
| Source | `tests/test_scan_store.py` |
| Lines | 243 (208 non-blank) |
| SHA-256 | `16dea346d87a870c9e0b8bd450221432a705c324d5f673a5e3fd3b59191cd670` |
| Classes | 4 |
| Module functions | 0 |
| Public methods | 13 |

## Athena-internal imports

- `athena`
- `modules.scan_store`

## Classes

### `TestScanHistory` (line 31)

| Method | Signature | Summary |
|---|---|---|
| `test_record_and_read_back` | `def test_record_and_read_back(self, tmp_path)` |  |
| `test_missing_scan_returns_none` | `def test_missing_scan_returns_none(self, tmp_path)` |  |
| `test_list_order_and_severity_counts` | `def test_list_order_and_severity_counts(self, tmp_path)` |  |
| `test_export_json_and_csv` | `def test_export_json_and_csv(self, tmp_path)` |  |
| `test_db_path_env_override` | `def test_db_path_env_override(self, tmp_path, monkeypatch)` |  |

### `TestDurableQueue` (line 94)

| Method | Signature | Summary |
|---|---|---|
| `test_enqueue_status_lifecycle` | `def test_enqueue_status_lifecycle(self, tmp_path)` |  |
| `test_stale_running_requeued` | `def test_stale_running_requeued(self, tmp_path)` |  |
| `test_unknown_job_returns_none` | `def test_unknown_job_returns_none(self, tmp_path)` |  |

### `TestHistoryAPI` (line 129)

| Method | Signature | Summary |
|---|---|---|
| `test_scans_endpoints` | `def test_scans_endpoints(self, tmp_path, monkeypatch)` |  |
| `test_export_endpoint` | `def test_export_endpoint(self, tmp_path, monkeypatch)` |  |
| `test_status_falls_back_to_store` | `def test_status_falls_back_to_store(self, tmp_path, monkeypatch)` |  |

### `TestHistoryCLI` (line 215)

| Method | Signature | Summary |
|---|---|---|
| `test_history_lists_scans` | `def test_history_lists_scans(self, tmp_path, monkeypatch, capsys)` |  |
| `test_export_history_to_file` | `def test_export_history_to_file(self, tmp_path, monkeypatch)` |  |
