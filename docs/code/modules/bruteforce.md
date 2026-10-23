<!-- GENERATED FILE - DO NOT EDIT BY HAND.
     Regenerate: python scripts/gen_module_docs.py
     Verify:     python scripts/gen_module_docs.py --check -->

# `modules/bruteforce.py`

> _(no module docstring - consider adding one)_

| Stat | Value |
|---|---|
| Source | `modules/bruteforce.py` |
| Lines | 466 (372 non-blank) |
| SHA-256 | `2c620b15e7455a8ce691f28cb8d5bbaa842970e4e08f222aae6efcda60994602` |
| Classes | 1 |
| Module functions | 0 |
| Public methods | 4 |

## Athena-internal imports

- `modules.console`

## Classes

### `BruteforceModule` (line 12)

| Method | Signature | Summary |
|---|---|---|
| `bruteforce_login_forms` | `async def bruteforce_login_forms(self, login_forms: List[Dict[str, Any]], custom_username_file: Optional[str]=None, custom_password_file: Optional[str]=None) -> List[Dict[str, Any]]` | Bruteforce discovered login forms with custom wordlists support |
| `intelligent_bruteforce` | `async def intelligent_bruteforce(self, login_forms: List[Dict[str, Any]]) -> List[Dict[str, Any]]` | ML-based password prediction and intelligent bruteforce |
| `slow_spray` | `async def slow_spray(self, login_forms: List[Dict[str, Any]]) -> Dict[str, Any]` | Rate-limited credential spray for panel logins (cPanel/Webmail/WHM) Deliberately slow: sequential attempts, 4-9s randomized gaps, immediate abort on lockout signals, and every heuristic success re-verified with a ... |
| `close` | `async def close(self) -> None` |  |
