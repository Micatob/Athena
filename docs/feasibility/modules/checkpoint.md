# Feasibility & Plan: `modules/checkpoint.py`

## Overview

Crash-resilient pipeline checkpoints (`CheckpointManager`). Per-target dir `~/.athena/checkpoints/<sha256[:16]>/` with `state.json` + per-stage payloads + `vuln_progress.json`. Atomic writes; 24h staleness. CLI: `--resume --restart --checkpoint-dir`. ~260 lines, 1 class.

## Feasibility Analysis

### Technical Feasibility
- **Buildable:** Yes — stdlib (json, pathlib, hashlib, atomic file writes)
- **Dependencies:** None external
- **Complexity:** Medium — atomic writes, staleness, stage payload serialization (CVE dataclasses → JSON-safe)
- **Risk:** Low — checkpoints are additive; stale ones ignored with warning

### Operational Feasibility
- **Deployable:** Yes — `--resume` continues latest checkpoint; `--restart` ignores
- **Performance:** Checkpoint write after each stage; vuln scanner checkpoints every 25 URLs
- **Reliability:** SIGINT handler flushes checkpoints and exits 130; atomic writes prevent corruption

### Security Feasibility
- **Safe-mode compliant:** Yes — checkpoints store scan data only; no credentials
- **Data handling:** Passwords never checkpointed; sessions are in-memory

## Plan

### Current State
- `save/load/has/drop_stage`, `save/load/clear_progress`, `clear` (`--restart`)
- `is_stale()` — 24h staleness
- `athena.py::_resumable_stage()` wraps discovery/vuln/tools/bruteforce/enumeration/cve/ai/exploitation
- CVE stage converts dataclasses via `cve_results_to_json/from_json`
- Vuln scanner checkpoints URL progress every 25 URLs (`skip_urls` resume)

### Short-term (next session)
- Verify resume produces byte-identical report inputs for completed stages
- Test crash + resume with mock counters

### Long-term
- Checkpoint compression for large scan payloads
- Cross-machine checkpoint transfer

### Risks & Mitigations
| Risk | Mitigation |
|------|------------|
| Stale checkpoints cause wrong results | 24h staleness with warning; ignored beyond |
| Checkpoint corruption mid-write | Atomic writes (write temp + rename) |

## Related Docs
- Generated code map: `docs/code/modules/checkpoint.md`
- Tests: `docs/code/tests/test_checkpoint.md`
