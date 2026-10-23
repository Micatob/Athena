# Feasibility & Plan: `modules/rate_limiter.py`

## Overview

Per-engagement rate limiting with sliding window (token bucket), burst control, per-engagement config, violation tracking. ~198 lines, 3 classes.

## Feasibility Analysis

### Technical Feasibility
- **Buildable:** Yes — stdlib + asyncio
- **Dependencies:** None external
- **Complexity:** Low — token bucket algorithm
- **Risk:** Low — well-understood algorithm

### Operational Feasibility
- **Deployable:** Yes — used by API server and scan pipeline
- **Performance:** Negligible overhead per request
- **Reliability:** Per-engine isolation; failure in one limiter doesn't affect others

### Security Feasibility
- **Safe-mode compliant:** Yes — rate limiting is safety mechanism
- **Data handling:** No sensitive data stored; counters only

## Plan

### Current State
- `RateLimiter`, `RateLimitConfig`, `RateLimitResult`
- Sliding window token bucket; burst limit; per-engagement + per-operator
- `check_limit()`, `get_usage_stats()`

### Short-term (next session)
- Integrate with API rate limits (`RATE_LIMIT_SCAN` 5/min)
- Violation tracking with escalation

### Long-term
- Distributed rate limiting (Redis) for multi-instance deployments
- Adaptive rate limits based on target response

### Risks & Mitigations
| Risk | Mitigation |
|------|------------|
| Rate limiter blocks legitimate scans | Per-engagement config; operator can tune |
| Memory growth from counters | Window-based eviction of old entries |

## Related Docs
- Generated code map: `docs/code/modules/rate_limiter.md`
- Tests: `docs/code/tests/test_rate_limiter.md`
- README: `README.md` §Rate Limiting
