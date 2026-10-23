<!-- GENERATED FILE - DO NOT EDIT BY HAND.
     Regenerate: python scripts/gen_module_docs.py
     Verify:     python scripts/gen_module_docs.py --check -->

# `modules/rate_limiter.py`

> Athena Per-Engagement Rate Limiter Provides rate limiting scoped to individual engagements

| Stat | Value |
|---|---|
| Source | `modules/rate_limiter.py` |
| Lines | 198 (147 non-blank) |
| SHA-256 | `3ad865f82cfbb6f1b135e11fb0a1eaaffddc4e0b1a81d3f1768d8d035d5ed33f` |
| Classes | 3 |
| Module functions | 1 |
| Public methods | 6 |

## Classes

### `RateLimitConfig` (line 24)

Configuration for a rate limit bucket

### `RateLimitResult` (line 33)

Result of a rate limit check

| Method | Signature | Summary |
|---|---|---|
| `to_dict` | `def to_dict(self) -> Dict[str, Any]` |  |

### `EngagementRateLimiter` (line 51)

Per-engagement rate limiter with sliding window

| Method | Signature | Summary |
|---|---|---|
| `configure_engagement` | `def configure_engagement(self, engagement_id: str, config: RateLimitConfig) -> None` | Set rate limit configuration for an engagement |
| `check` | `def check(self, engagement_id: str, operator: str='', action: str='') -> RateLimitResult` | Check if a request is allowed under the rate limit Args: engagement_id: The engagement to check operator: The operator making the request action: The action being performed Returns: RateLimitResult with allow/deny ... |
| `get_violations` | `def get_violations(self, engagement_id: str='') -> Dict[str, int]` | Get rate limit violations for an engagement or all |
| `reset` | `def reset(self, engagement_id: str='') -> None` | Reset rate limit state for an engagement or all |
| `get_usage` | `def get_usage(self, engagement_id: str) -> Dict[str, Any]` | Get current usage statistics for an engagement |

## Module functions

| Function | Signature | Summary |
|---|---|---|
| `create_rate_limiter` | `def create_rate_limiter(default_config: Optional[RateLimitConfig]=None) -> EngagementRateLimiter` | Create a rate limiter instance |
