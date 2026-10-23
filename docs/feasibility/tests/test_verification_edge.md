# Feasibility & Plan: `tests/test_verification_edge.py`

## Overview

Verification edge: evidence re-verification (L1/L2) + reachability fixes. 58 tests: recipe classification, every HTTP recipe via aioresponses, observation, network-error flag, circuit breaker, runner wiring, coverage stats, `--no-verify`, reachability retries, `known_reachable` bypass, report Proof line/OBSERVED label/proof fields. ~895 lines, 12 classes.

## Feasibility Analysis

### Technical Feasibility
- **Buildable:** Yes — pytest + aioresponses
- **Dependencies:** `modules.verification.reverify`, `modules.exploitation_runner`
- **Complexity:** High — recipe dispatch, mock HTTP, circuit breaker, runner wiring
- **Risk:** Low — all mocked; no network

### Operational Feasibility
- **Deployable:** Yes — `pytest tests/test_verification_edge.py -q`
- **Performance:** Fast — mocked HTTP; no real waits
- **Reliability:** 58 tests cover all recipes + edge cases; no 60s OOB wait in tests

### Security Feasibility
- **Safe-mode compliant:** Yes — tests verify read-only re-verification
- **Data handling:** Mock HTTP responses; no real targets

## Plan

### Current State
- 58 tests: recipe classification (observation vs HTTP vs no-recipe), marker/header/exposure re-reads, network-error flag, circuit breaker (3 consecutive errors), runner wiring (handler fallback + disabled-legacy), coverage stats, `--no-verify`, reachability retries, `known_reachable` bypass, report Proof line/OBSERVED label/proof fields

### Short-term (next session)
- Add additional recipe tests (boolean differential, vhost differential)
- Live scan: verify `Proof: ...` lines instead of `proven: 0`

### Long-term
- Verification result caching tests
- Cross-finding verification correlation

### Risks & Mitigations
| Risk | Mitigation |
|------|------------|
| Circuit breaker too aggressive | 3 consecutive errors threshold; configurable |
| Live re-check disproves detection | Tested: live result outranks stale markers |

## Related Docs
- Generated code map: `docs/code/tests/test_verification_edge.md`
- Reverify: `docs/code/modules/verification/reverify.md`
- Session: `SESSION_STATE.md` (2026-10-22 verification engine)
