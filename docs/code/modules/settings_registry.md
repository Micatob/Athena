<!-- GENERATED FILE - DO NOT EDIT BY HAND.
     Regenerate: python scripts/gen_module_docs.py
     Verify:     python scripts/gen_module_docs.py --check -->

# `modules/settings_registry.py`

> Athena - Settings Registry (Athena native tunables) Single description of every tunable: key, type, default, bounds, stealth cap. Derived lists (rate caps, timeouts) are queries over it, never hand-aligned. Wraps ...

| Stat | Value |
|---|---|
| Source | `modules/settings_registry.py` |
| Lines | 89 (75 non-blank) |
| SHA-256 | `731077e26c1c7aa5f40bd6353d80d00b0d4e00de279b6b924db188841829c636` |
| Classes | 1 |
| Module functions | 3 |
| Public methods | 0 |

## Classes

### `Setting` (line 15)

## Module functions

| Function | Signature | Summary |
|---|---|---|
| `get` | `def get(key: str, stealth: bool=False) -> Any` |  |
| `as_dict` | `def as_dict(stealth: bool=False) -> Dict[str, Any]` |  |
| `describe` | `def describe() -> List[Dict[str, Any]]` |  |
