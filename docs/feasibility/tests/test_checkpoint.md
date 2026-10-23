# Feasibility & Plan: `tests/test_checkpoint.py`

## Overview

Prompt A criterion 1: checkpoint save / crash / resume units. Simulates stage crash with mock counters: resumed run must not re-run completed stages; report inputs match no-crash baseline. ~148 lines, 2 classes.

## Feasibility Analysis

### Technical Feasibility
- **Buildable:** Yes — pytest + mock
- **Dependencies:** `modules.checkpoint`
- **Complexity:** Low — checkpoint save/load/resume with mock counters
- **Risk:** Low — tests are hermetic

### Operational Feasibility
- **Deployable:** Yes — `pytest tests/test_checkpoint.py` (7 tests, all pass)
- **Performance:** Fast — in-memory checkpoint ops
- **Reliability:** Crash+resume test with mock counter asserting byte-identical report inputs

### Security Feasibility
- **Safe-mode compliant:** Yes — tests only
- **Data handling:** Synthetic checkpoint data; no credentials

## Plan

### Current State
- 7 tests including crash+resume mock-counter test
- Asserts report inputs match no-crash baseline after resume
- Verifies completed stages not re-run

### Short-term (next session)
- Add live scan interrupt + resume test
- Verify checkpoint staleness (24h) behavior

### Long-term
- Cross-machine checkpoint transfer test
- Compressed checkpoint test

### Risks & Mitigations
| Risk | Mitigation |
|------|------------|
| Checkpoint corruption | Atomic writes (temp + rename) tested |
| Stale checkpoints | 24h staleness test planned |

## Related Docs
- Generated code map: `docs/code/tests/test_checkpoint.md`
- Checkpoint: `docs/code/modules/checkpoint.md`
- Prompt A: `PROMPT_A_RESILIENCE.md` §Checkpoint / resume
