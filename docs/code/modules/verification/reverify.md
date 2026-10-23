<!-- GENERATED FILE - DO NOT EDIT BY HAND.
     Regenerate: python scripts/gen_module_docs.py
     Verify:     python scripts/gen_module_docs.py --check -->

# `modules/verification/reverify.py`

> Evidence-based re-verification: turn a scanner detection into a proven finding Three proof recipes, cheapest first:

| Stat | Value |
|---|---|
| Source | `modules/verification/reverify.py` |
| Lines | 1078 (910 non-blank) |
| SHA-256 | `8eaadbb09ab50f919e057663b91c0d01516fc3c9d26d8802277ce5d5b1cc9470` |
| Classes | 3 |
| Module functions | 1 |
| Public methods | 2 |

## Athena-internal imports

- `modules.http_utils`

## Classes

### `NetworkError` (line 127)

**Bases:** `Exception`

A probe could not reach the host (DNS/timeout/TLS/refused)

### `HostUnreachable` (line 131)

**Bases:** `NetworkError`

The circuit breaker tripped: too many consecutive connection errors

### `ReVerifier` (line 491)

Runs read-only re-verification recipes against recorded findings

| Method | Signature | Summary |
|---|---|---|
| `close` | `async def close(self) -> None` |  |
| `verify` | `async def verify(self, finding: Dict[str, Any], recipe: Optional[str]=None) -> Dict[str, Any]` | Re-verify ``finding``; returns a verdict dict, never raises |

## Module functions

| Function | Signature | Summary |
|---|---|---|
| `recipe_for` | `def recipe_for(finding: Dict[str, Any]) -> Optional[str]` | Pick the re-verification recipe for a finding, or None ``None`` means "no read-only proof applies here" - the caller falls back to its exploit handler (if the type has one) or reports inconclusive |
