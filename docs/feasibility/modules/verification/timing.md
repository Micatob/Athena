# Feasibility & Plan: `modules/verification/timing.py`

## Overview

Differential timing verification for time-based injection. N-round differential (3 benign vs 3 payload/level; median + MAD; factor 2.5; min_delta 0.5s). WAF-aware: aborts on 403/406 x2. Verdicts: `confirmed_timing` \| `inconclusive_timing` \| `skipped_waf`. ~241 lines, 3 classes.

## Feasibility Analysis

### Technical Feasibility
- **Buildable:** Yes — aiohttp, statistics (median/MAD)
- **Dependencies:** `aiohttp` for HTTP probes
- **Complexity:** Medium — statistical timing analysis; WAF awareness
- **Risk:** Low — statistical, not deterministic; inconclusive is honest outcome

### Operational Feasibility
- **Deployable:** Yes — used by `ExploitationRunner` as second opinion for inconclusive SQLi/SSTI/LDAPi
- **Performance:** N-round probes per finding; bounded by WAF gate delays
- **Reliability:** Median + MAD filters noise; WAF-aware abort prevents wasted time

### Security Feasibility
- **Safe-mode compliant:** Yes — read-only timing probes
- **WAF awareness:** Reuses existing WAF gate result; keeps delays in stealth band

## Plan

### Current State
- N-round differential timing (3 benign vs 3 payload/level)
- Median + MAD; factor 2.5; min_delta 0.5s
- WAF-aware abort on 403/406 x2 → `skipped_waf`
- Verdicts: `confirmed_timing` \| `inconclusive_timing` \| `skipped_waf`

### Short-term (next session)
- Unit test: benign 200ms vs payload 800ms → `confirmed_timing`; both ~200ms → `inconclusive_timing`
- Integrate timing into `ExploitationRunner` `proof_kind` (`timing`)

### Long-term
- Adaptive round count based on host response variance
- Cross-host timing baseline comparison

### Risks & Mitigations
| Risk | Mitigation |
|------|------------|
| False timing confirmation on slow host | Median + MAD; factor 2.5; min_delta 0.5s |
| WAF blocks timing probes | `skipped_waf` verdict; no time burned |

## Related Docs
- Generated code map: `docs/code/modules/verification/timing.md`
- Tests: `docs/code/tests/test_verification.md`
- Prompt A: `PROMPT_A_RESILIENCE.md` §Timing-based confirmation
