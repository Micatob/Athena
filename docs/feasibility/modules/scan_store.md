# Feasibility & Plan: `modules/scan_store.py`

## Overview

Durable scan history + queue (Prompt C - Operations). SQLite (`~/.athena/athena.db`, `ATHENA_DB_PATH` override, `--store` flag): `scans`, `findings` (cap 2000/scan), `jobs` (durable QUEUED → RUNNING → COMPLETE|FAILED). `export_scan()` re-emits json/csv. ~346 lines, 1 class.

## Feasibility Analysis

### Technical Feasibility
- **Buildable:** Yes — stdlib `sqlite3` only
- **Dependencies:** None external
- **Complexity:** Low — straightforward schema; every function degrades on SQLite failure
- **Risk:** Low — store never breaks scans/API; degrades gracefully

### Operational Feasibility
- **Deployable:** Yes — `--history`, `--export-history ID`, `--store` CLI flags
- **Performance:** SQLite local; negligible overhead per scan
- **Reliability:** Startup requeues stale RUNNING jobs; `/scan/status` falls back to store

### Security Feasibility
- **Safe-mode compliant:** Yes — store is local; no network
- **Data handling:** Findings stored as full JSON; cap 2000/scan prevents unbounded growth

## Plan

### Current State
- `scans` (target/mode/status/summary/findings count/report path), `findings`, `jobs`
- `export_scan()` re-emits json/csv (HTML stays live-only — needs discovery payload)
- `POST /scan` persists job durably; `_run_background_scan` mirrors status
- `GET /scans`, `GET /scans/<id>` (+severity counts), `GET /scans/<id>/export?format=json\|csv`

### Short-term (next session)
- Test fixtures use tmp `ATHENA_DB_PATH` (avoid writing to operator's real DB)
- End-to-end: scan → store → history → export

### Long-term
- Scan comparison / diff between runs
- Scheduled/scan queue worker pool

### Risks & Mitigations
| Risk | Mitigation |
|------|------------|
| SQLite corruption | Store degrades on failure; scans continue |
| Test pollution of real DB | Fixtures set `ATHENA_DB_PATH` to tmp dir |

## Related Docs
- Generated code map: `docs/code/modules/scan_store.md`
- Tests: `docs/code/tests/test_scan_store.md`
- README: `README.md` §History: SQLite store, queue & exports
