# Feasibility & Plan: `tests/test_verification.py`

## Overview

Prompt A criteria 2-3: timing + OOB verification units. All transports stubbed/faked: no real network, no waiting on 60s OOB window (fake collector answers polls immediately). 9 tests. ~199 lines, 3 classes.

## Feasibility Analysis

### Technical Feasibility
- **Buildable:** Yes — pytest + mock
- **Dependencies:** `modules.verification.timing`, `modules.verification.oob`
- **Complexity:** Low — timing statistics + OOB polling with fake collector
- **Risk:** Low — all transports stubbed

### Operational Feasibility
- **Deployable:** Yes — `pytest tests/test_verification.py -q`
- **Performance:** Fast — no real timing waits or OOB polling
- **Reliability:** Fake collector answers polls immediately; no 60s wait

### Security Feasibility
- **Safe-mode compliant:** Yes — tests verify verification logic
- **Data handling:** Mock timing data; no real targets

## Plan

### Current State
- 9 tests: timing confirmed/inconclusive/skipped_waf; OOB confirmed/inconclusive/skipped_no_collector
- Timing test: benign 200ms vs payload 800ms → confirmed; both ~200ms → inconclusive
- OOB test: callback received → confirmed; no callback in wait window → inconclusive

### Short-term (next session)
- Add WAF-aware abort test (403/406 x2 → skipped_waf)
- Add OOB third-party gate test (`--allow-oob-third-party`)

### Long-term
- Cross-recipe verification test (timing + OOB second opinion)
- Verification confidence scoring tests

### Risks & Mitigations
| Risk | Mitigation |
|------|------------|
| Timing test flakiness | All transports mocked; deterministic timing values |
| OOB wait hangs tests | Fake collector answers immediately; no real wait |

## Related Docs
- Generated code map: `docs/code/tests/test_verification.md`
- Timing: `docs/code/modules/verification/timing.md`
- OOB: `docs/code/modules/verification/oob.md`
- Prompt A: `PROMPT_A_RESILIENCE.md` §Real proof: timing + OOB verification
