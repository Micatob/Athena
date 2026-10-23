<!-- GENERATED FILE - DO NOT EDIT BY HAND.
     Regenerate: python scripts/gen_module_docs.py
     Verify:     python scripts/gen_module_docs.py --check -->

# `tests/test_install_tools.py`

> Installer: offline unit tests (no network).

| Stat | Value |
|---|---|
| Source | `tests/test_install_tools.py` |
| Lines | 67 (47 non-blank) |
| SHA-256 | `3fc02468a4caa9d5301ee799d485ff6fdba591b9d4d1e613cb805c54d7b31c82` |
| Classes | 0 |
| Module functions | 8 |
| Public methods | 0 |

## Athena-internal imports

- `modules.tool_bridge`
- `scripts.install_tools`

## Module functions

| Function | Signature | Summary |
|---|---|---|
| `test_tools_dir_override` | `def test_tools_dir_override()` |  |
| `test_tools_dir_default_is_per_user` | `def test_tools_dir_default_is_per_user()` |  |
| `test_asset_urls_windows_names` | `def test_asset_urls_windows_names()` |  |
| `test_asset_urls_httpx` | `def test_asset_urls_httpx()` |  |
| `test_verify_reports_missing_without_network` | `def test_verify_reports_missing_without_network(tmp_path, monkeypatch, capsys)` |  |
| `test_extract_sqlmap_takes_tree_not_single_file` | `def test_extract_sqlmap_takes_tree_not_single_file(tmp_path)` | Regression: the single-file scan grabbed only the sqlmap.py launcher, leaving a FILE named `sqlmap` and a shim to nowhere. |
| `test_verify_rejects_stray_sqlmap_file` | `def test_verify_rejects_stray_sqlmap_file(tmp_path, capsys)` |  |
| `test_verify_accepts_sqlmap_tree` | `def test_verify_accepts_sqlmap_tree(tmp_path, monkeypatch, capsys)` |  |
