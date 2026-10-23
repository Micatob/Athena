<!-- GENERATED FILE - DO NOT EDIT BY HAND.
     Regenerate: python scripts/gen_module_docs.py
     Verify:     python scripts/gen_module_docs.py --check -->

# `modules/serialized_scan.py`

> Athena - Serialized-object passive detection (Athena native) Detects insecure-deserialization sinks WITHOUT deserializing. Bomb-safe: base64-decode capped, recursion capped, never eval/pickle.loads. Writes info + ...

| Stat | Value |
|---|---|
| Source | `modules/serialized_scan.py` |
| Lines | 88 (75 non-blank) |
| SHA-256 | `2348314456af2cf1708090d4ab273056a5461256ec78bc0dfe739d1bec2050b2` |
| Classes | 0 |
| Module functions | 2 |
| Public methods | 0 |

## Module functions

| Function | Signature | Summary |
|---|---|---|
| `scan_values` | `def scan_values(values: List[str], where: str='param') -> List[Dict[str, Any]]` |  |
| `scan_response` | `def scan_response(headers: Dict[str, str], cookies: List[str], params: List[str]) -> Dict[str, Any]` |  |
