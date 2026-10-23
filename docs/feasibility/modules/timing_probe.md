# Feasibility & Plan: `modules/timing_probe.py`

## Overview

Confirmed timing-oracle verification. Single slow HTTP response proves nothing; real hosts answer in 1-25s depending on load. A payload that "took 7.5s" against a 14s baseline is a false positive, not an injection. ~139 lines, 0 classes.

## Feasibility Analysis

### Technical Feasibility
- **Buildable:** Yes — stdlib + aiohttp
- **Dependencies:** `aiohttp`
- **Complexity:** Low — timing comparison logic
- **Risk:** Low — honesty-first design; inconclusive is default

## Plan

### Current State
- Timing oracle honesty framework
- Baseline vs payload comparison required
- No single-response confirmation

### Short-term (next session)
- Integrate with `modules/verification/timing.py` (N-round differential supersedes single probe)
- Deprecate in favor of statistical timing verification

### Long-term
- Retire timing_probe in favor of verification/timing module

### Risks & Mitigations
| Risk | Mitigation |
|------|------------|
| False timing confirmation | Single response never sufficient; baseline comparison required |
| Host load variance | N-round differential with median + MAD (verification/timing) |

## Related Docs
- Generated code map: `docs/code/modules/timing_probe.md`
- Verification timing: `docs/code/modules/verification/timing.md`
