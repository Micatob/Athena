<!-- GENERATED FILE - DO NOT EDIT BY HAND.
     Regenerate: python scripts/gen_module_docs.py
     Verify:     python scripts/gen_module_docs.py --check -->

# `modules/os_detector.py`

> _(no module docstring - consider adding one)_

| Stat | Value |
|---|---|
| Source | `modules/os_detector.py` |
| Lines | 267 (242 non-blank) |
| SHA-256 | `6ae7d4c94c982109c8737cd9ae71704afbd91f6c764ced434d9bc9e7dfd21227` |
| Classes | 1 |
| Module functions | 0 |
| Public methods | 2 |

## Athena-internal imports

- `modules.evasion`

## Classes

### `OSDetector` (line 65)

| Method | Signature | Summary |
|---|---|---|
| `detect_os_by_ttl` | `async def detect_os_by_ttl(self, host: str, port: int=80) -> Dict[str, Any]` |  |
| `detect_os_by_banner` | `async def detect_os_by_banner(self, banner: str) -> Dict[str, Any]` |  |
