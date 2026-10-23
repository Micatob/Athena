<!-- GENERATED FILE - DO NOT EDIT BY HAND.
     Regenerate: python scripts/gen_module_docs.py
     Verify:     python scripts/gen_module_docs.py --check -->

# `modules/plugin_system.py`

> _(no module docstring - consider adding one)_

| Stat | Value |
|---|---|
| Source | `modules/plugin_system.py` |
| Lines | 63 (53 non-blank) |
| SHA-256 | `1a50c665fed1f034bafb0dee8ace679a70d6e84544013dba9dc206776b64d231` |
| Classes | 2 |
| Module functions | 0 |
| Public methods | 5 |

## Classes

### `BasePlugin` (line 11)

**Bases:** `ABC`

| Method | Signature | Summary |
|---|---|---|
| `run` | `async def run(self, target: str, **kwargs) -> List[Dict[str, Any]]` |  |
| `get_metadata` | `def get_metadata(self) -> Dict[str, Any]` |  |

### `PluginLoader` (line 26)

| Method | Signature | Summary |
|---|---|---|
| `get_plugin` | `def get_plugin(self, name: str) -> Optional[BasePlugin]` |  |
| `list_plugins` | `def list_plugins(self) -> List[Dict[str, Any]]` |  |
| `run_plugin` | `async def run_plugin(self, name: str, target: str, **kwargs) -> List[Dict[str, Any]]` |  |
