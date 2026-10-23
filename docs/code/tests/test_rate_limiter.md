<!-- GENERATED FILE - DO NOT EDIT BY HAND.
     Regenerate: python scripts/gen_module_docs.py
     Verify:     python scripts/gen_module_docs.py --check -->

# `tests/test_rate_limiter.py`

> tests/test_rate_limiter.py – Per-Engagement Rate Limiter Tests Covers: * Basic rate limiting * Burst limiting * Per-engagement configuration * Violation tracking * Usage statistics

| Stat | Value |
|---|---|
| Source | `tests/test_rate_limiter.py` |
| Lines | 242 (164 non-blank) |
| SHA-256 | `c8d7b0451836c0f95a66edd9b3260c71028394cc956d37249c0edbd37cfecddb` |
| Classes | 8 |
| Module functions | 2 |
| Public methods | 16 |

## Athena-internal imports

- `modules.rate_limiter`

## Classes

### `TestRateLimitConfig` (line 44)

| Method | Signature | Summary |
|---|---|---|
| `test_default_config` | `def test_default_config(self)` |  |
| `test_custom_config` | `def test_custom_config(self)` |  |

### `TestBasicRateLimiting` (line 56)

| Method | Signature | Summary |
|---|---|---|
| `test_allows_under_limit` | `def test_allows_under_limit(self, limiter)` |  |
| `test_denies_over_limit` | `def test_denies_over_limit(self, limiter)` |  |
| `test_remaining_count` | `def test_remaining_count(self, limiter)` |  |

### `TestBurstLimiting` (line 84)

| Method | Signature | Summary |
|---|---|---|
| `test_allows_under_burst` | `def test_allows_under_burst(self, limiter)` |  |
| `test_denies_over_burst` | `def test_denies_over_burst(self, limiter)` |  |

### `TestPerEngagementConfig` (line 108)

| Method | Signature | Summary |
|---|---|---|
| `test_different_limits_per_engagement` | `def test_different_limits_per_engagement(self, limiter)` |  |

### `TestViolationTracking` (line 130)

| Method | Signature | Summary |
|---|---|---|
| `test_tracks_violations` | `def test_tracks_violations(self, limiter)` |  |
| `test_violations_per_engagement` | `def test_violations_per_engagement(self, limiter)` |  |

### `TestUsageStatistics` (line 159)

| Method | Signature | Summary |
|---|---|---|
| `test_usage_stats` | `def test_usage_stats(self, limiter)` |  |
| `test_usage_multiple_operators` | `def test_usage_multiple_operators(self, limiter)` |  |

### `TestReset` (line 185)

| Method | Signature | Summary |
|---|---|---|
| `test_reset_engagement` | `def test_reset_engagement(self, limiter)` |  |
| `test_reset_all` | `def test_reset_all(self, limiter)` |  |

### `TestRateLimitResult` (line 221)

| Method | Signature | Summary |
|---|---|---|
| `test_to_dict` | `def test_to_dict(self)` |  |
| `test_denied_result` | `def test_denied_result(self)` |  |

## Module functions

| Function | Signature | Summary |
|---|---|---|
| `limiter` | `def limiter()` |  |
| `custom_config` | `def custom_config()` |  |
