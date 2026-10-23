# Feasibility & Plan: `tests/test_scan_store.py`

## Overview

Prompt C: SQLite history + durable queue units (tmp DB, no server). 13 tests: record/read/list/counts/exports, queue lifecycle + stale requeue, API history/export/status-fallback, CLI history/export. ~243 lines, 4 classes.

## Feasibility Analysis

### Technical Feasibility
- **Buildable:** Yes — pytest + sqlite3
- **Dependencies:** `modules.scan_store` (stdlib sqlite3)
- **Complexity:** Low — SQLite CRUD + queue lifecycle
- **Risk:** Low — tmp DB; no server; no network

### Operational Feasibility
- **Deployable:** Yes — `pytest tests/test_scan_store.py` (13 tests, all pass)
- **Performance:** Fast — in-memory/tmp SQLite
- **Reliability:** Fixtures set `ATHENA_DB_PATH` to tmp dir (no real DB pollution)

### Security Feasibility
- **Safe-mode compliant:** Yes — tests only
- **Data handling:** Synthetic scan data; tmp DB cleaned up

## Plan

### Current State
- 13 tests: record/read/list/counts/exports, queue lifecycle, stale requeue, API history/export, status fallback, CLI history/export
- `test_api.py` POST-/scan tests previously wrote to operator's real DB — fixed via tmp `ATHENA_DB_PATH`

### Short-term (next session)
- End-to-end: scan → store → history → export CLI test
- Scan comparison/diff tests

### Long-term
- Scan queue worker pool tests
- Distributed scan store tests

### Risks & Mitigations
| Risk | Mitigation |
|------|------------|
| Test writes to real DB | Fixtures set `ATHENA_DB_PATH` to tmp dir; real DB removed |
| SQLite corruption | Store degrades on failure; scans continue |

## Related Docs
- Generated code map: `docs/code/tests/test_scan_store.md`
- Scan store: `docs/code/modules/scan_store.md`
- Session: `SESSION_STATE.md` (2026-10-13 Prompt C)
