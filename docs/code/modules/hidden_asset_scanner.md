<!-- GENERATED FILE - DO NOT EDIT BY HAND.
     Regenerate: python scripts/gen_module_docs.py
     Verify:     python scripts/gen_module_docs.py --check -->

# `modules/hidden_asset_scanner.py`

> _(no module docstring - consider adding one)_

| Stat | Value |
|---|---|
| Source | `modules/hidden_asset_scanner.py` |
| Lines | 551 (506 non-blank) |
| SHA-256 | `3b3f2c20dfc310b25c1c693f96507b57e1ac83298ca26e7783b955b5f1324e21` |
| Classes | 1 |
| Module functions | 2 |
| Public methods | 10 |

## Athena-internal imports

- `modules.console`
- `modules.framework_config`

## Classes

### `HiddenAssetScanner` (line 132)

| Method | Signature | Summary |
|---|---|---|
| `close` | `async def close(self) -> None` |  |
| `run` | `async def run(self, target: str, baseline_body: str='', baseline_length: int=0) -> Dict[str, Any]` |  |
| `scan_hidden_paths` | `async def scan_hidden_paths(self, target: str) -> None` |  |
| `scan_backup_files` | `async def scan_backup_files(self, target: str) -> None` |  |
| `check_security_headers` | `async def check_security_headers(self, target: str) -> None` |  |
| `test_http_methods` | `async def test_http_methods(self, target: str) -> None` |  |
| `check_directory_listing` | `async def check_directory_listing(self, target: str) -> None` |  |
| `check_default_credentials` | `async def check_default_credentials(self, target: str) -> None` |  |
| `check_cors` | `async def check_cors(self, target: str) -> None` |  |
| `check_verbose_errors` | `async def check_verbose_errors(self, target: str) -> None` |  |

## Module functions

| Function | Signature | Summary |
|---|---|---|
| `load_path_wordlist` | `def load_path_wordlist() -> List[str]` | Paths from the shipped wordlist file (``common_files.txt``), else [] Resolves ``FrameworkConfig.DEFAULT_WORDLIST`` (env ``DEFAULT_WORDLIST``) against the repo root. Blank lines and ``#`` comments are skipped Never ... |
| `active_paths` | `def active_paths() -> List[str]` | Wordlist paths when shipped, else the built-in ``HIDDEN_PATHS`` |
