# Feasibility & Plan: `modules/verification/__init__.py`

## Overview

Second-opinion verification for scanner findings. Exploitation runner's handlers match success signatures; when nothing matches, finding dies as `inconclusive`. Verification modules spend effort turning detections into proven findings or honest leads. ~37 lines, 0 classes.

## Feasibility Analysis

### Technical Feasibility
- **Buildable:** Yes — stdlib
- **Dependencies:** `modules.verification.timing`, `modules.verification.oob`, `modules.verification.reverify`
- **Complexity:** Low — package init only
- **Risk:** Low — no logic in init

### Operational Feasibility
- **Deployable:** Yes — wired into `ExploitationRunner` (`enable_reverify` default ON)
- **Performance:** Read-only re-probes; bounded by circuit breaker (3 consecutive errors)
- **Reliability:** Network errors recorded as `verification.error`, never confirmed/disproved

### Security Feasibility
- **Safe-mode compliant:** Yes — read-only re-verification (GET/OPTIONS; payloads only replayed as scanner already sent)
- **OOB security:** Third-party collectors gated behind `--allow-oob-third-party`

## Plan

### Current State
- Package init exports timing, OOB, reverify submodules
- Verification is the "second opinion" layer for inconclusive findings

### Short-term (next session)
- Verify `--no-verify` / `--no-auto-exploit` alias works correctly
- Test: `--oob-domain` + `--oob-wait` for OOB callback proof

### Long-term
- Additional verification recipes (differential, boolean)
- Verification result caching across scan runs

### Risks & Mitigations
| Risk | Mitigation |
|------|------------|
| Verification burns time on dead hosts | Circuit breaker (3 consecutive errors); `_quick_reachable()` pre-check |
| OOB data leakage to third parties | `--allow-oob-third-party` required; default is local/domain collector only |

## Related Docs
- Generated code map: `docs/code/modules/verification/__init__.md`
- Timing: `docs/code/modules/verification/timing.md`
- OOB: `docs/code/modules/verification/oob.md`
- Reverify: `docs/code/modules/verification/reverify.md`
- Prompt A: `PROMPT_A_RESILIENCE.md` §Real proof: timing + OOB verification
