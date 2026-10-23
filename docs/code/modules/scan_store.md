<!-- GENERATED FILE - DO NOT EDIT BY HAND.
     Regenerate: python scripts/gen_module_docs.py
     Verify:     python scripts/gen_module_docs.py --check -->

# `modules/scan_store.py`

> Durable scan history + queue (Prompt C - Operations) The pipeline already checkpoints *in-progress* work (``modules/checkpoint``); this module remembers *finished* work: every completed scan lands in a local SQLite ...

| Stat | Value |
|---|---|
| Source | `modules/scan_store.py` |
| Lines | 346 (299 non-blank) |
| SHA-256 | `afb3a39b449948d4582be1d848fa2e2a7c34477df9c2f4321033d3bb6ca7ea92` |
| Classes | 1 |
| Module functions | 3 |
| Public methods | 10 |

## Athena-internal imports

- `modules.reporting`

## Classes

### `ScanStore` (line 87)

Thread-safe SQLite history + queue.  Open-per-instance, WAL mode

| Method | Signature | Summary |
|---|---|---|
| `close` | `def close(self) -> None` |  |
| `record_scan` | `def record_scan(self, target: str, mode: str='full', status: str='complete', summary: Optional[Dict[str, Any]]=None, findings: Optional[List[Dict[str, Any]]]=None, report_path: str='', started_at: str='') -> int` | Persist one finished scan; returns the scan id (0 on failure) |
| `get_scan` | `def get_scan(self, scan_id: int) -> Optional[Dict[str, Any]]` |  |
| `list_scans` | `def list_scans(self, limit: int=20) -> List[Dict[str, Any]]` |  |
| `findings_for` | `def findings_for(self, scan_id: int, severity: str='') -> List[Dict[str, Any]]` |  |
| `severity_counts` | `def severity_counts(self, scan_id: int) -> Dict[str, int]` |  |
| `enqueue` | `def enqueue(self, targets: List[str], mode: str='full', job_id: str='') -> str` | Queue an API scan; returns the job id ('' on failure) |
| `set_job_status` | `def set_job_status(self, job_id: str, status: str, error: str='') -> None` |  |
| `get_job` | `def get_job(self, job_id: str) -> Optional[Dict[str, Any]]` |  |
| `reset_stale_running` | `def reset_stale_running(self) -> int` | Requeue jobs stuck RUNNING (server died mid-scan) |

## Module functions

| Function | Signature | Summary |
|---|---|---|
| `default_db_path` | `def default_db_path() -> str` | Database file, honouring the ``ATHENA_DB_PATH`` override (tests) |
| `export_scan` | `def export_scan(store: ScanStore, scan_id: int, format: str='json') -> Optional[Any]` | Re-emit a stored scan: JSON/CSV string, SARIF string, else None History exports cover findings + summary. Full HTML reports are only produced live (they need the discovery payload, which is not stored) SARIF uses the ... |
| `open_store` | `def open_store(path: Optional[str]=None) -> Optional[ScanStore]` | Open the store, returning None (not raising) when unusable |
