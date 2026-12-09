<!-- GENERATED FILE - DO NOT EDIT BY HAND.
     Regenerate: python scripts/gen_module_docs.py
     Verify:     python scripts/gen_module_docs.py --check -->

# `modules/hard_guardrail.py`

> Athena - Hard Guardrail + Rules of Engagement (Athena native) Deterministic, non-disableable block for gov/mil/edu/int + operator denylist. RoE binds targets, exclusions, allowed techniques, time window, rate limits.

| Stat | Value |
|---|---|
| Source | `modules/hard_guardrail.py` |
| Lines | 124 (99 non-blank) |
| SHA-256 | `d3637df57e23a394eb3f08c3f05a8a75f10357f293c010dcf93283e02710d5e2` |
| Classes | 1 |
| Module functions | 2 |
| Public methods | 2 |

## Classes

### `RoE` (line 54)

Parsed Rules of Engagement. Fail-closed: empty scope denies all.

| Method | Signature | Summary |
|---|---|---|
| `from_dict` | `def from_dict(cls, data: Optional[Dict[str, Any]]) -> 'RoE'` |  |
| `check` | `def check(self, target: str, technique: str='') -> Dict[str, Any]` |  |

## Module functions

| Function | Signature | Summary |
|---|---|---|
| `hard_guardrail_reason` | `def hard_guardrail_reason(target: str) -> str` | Return block reason if the hard guardrail fires, else ''. |
| `is_hard_blocked` | `def is_hard_blocked(target: str) -> bool` |  |
