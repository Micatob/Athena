# Feasibility & Plan: `tests/test_none_hardening.py`

## Overview

None-hardening regression tests: a None anywhere in findings pipeline must never crash a scan. 8 tests including exact-crash repro through `generate_report`, timeout attempts, unreachable skip, None-attempt loop. ~211 lines, 2 classes.

## Feasibility Analysis

### Technical Feasibility
- **Buildable:** Yes — pytest
- **Dependencies:** `modules.reporting`, `modules.exploitation_runner`
- **Complexity:** Low — None-injection at aggregation boundaries
- **Risk:** Low — tests verify crash prevention

### Operational Feasibility
- **Deployable:** Yes — `pytest tests/test_none_hardening.py`
- **Performance:** Fast — unit tests
- **Reliability:** Reproduces exact `[!] Fatal error: 'NoneType' object has no attribute 'get'` crash and verifies fix

### Security Feas
- **Safe-mode compliant:** Yes — tests only
- **Data handling:** Synthetic None values; no real data

## Plan

### Current State
- 8 tests: exact-crash repro through `generate_report`, timeout attempts, unreachable skip, None-attempt loop
- Fixed 3 existing tests that assumed no gate (`test_run_auto_exploitation_returns_dict`, `test_external_tools` degrade/skip-flags)
- New fan-out-skip test in `test_external_tools.py`
- Full suite: 465 + 426 passed (891 total) split in halves

### Short-term (next session)
- Isolate original None producer (all scanner appends are dict literals)
- Add None-injection at additional aggregation boundaries

### Long-term
- Property-based testing for None resilience
- Fuzz testing of report generation

### Risks & Mitigations
| Risk | Mitigation |
|------|------------|
| None in findings crashes report | None-hardening: drop non-dicts + debug log, never raise |
| Unknown None source | Guards at every boundary make crash class impossible regardless of source |

## Related Docs
- Generated code map: `docs/code/tests/test_none_hardening.md`
- Reporting: `docs/code/modules/reporting.md`
- Session: `SESSION_STATE.md` (2026-10-12 None-crash fix)
