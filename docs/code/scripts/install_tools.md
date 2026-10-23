<!-- GENERATED FILE - DO NOT EDIT BY HAND.
     Regenerate: python scripts/gen_module_docs.py
     Verify:     python scripts/gen_module_docs.py --check -->

# `scripts/install_tools.py`

> Install Athena's optional external engines (GitHub-safe) Nothing is committed to the repo: this script downloads official release archives at install time into a per-user tools dir that ...

| Stat | Value |
|---|---|
| Source | `scripts/install_tools.py` |
| Lines | 324 (267 non-blank) |
| SHA-256 | `3af9b6356fe91b222d25869599a7ff48aeec904d6cc768801445acb4cbe650f5` |
| Classes | 0 |
| Module functions | 4 |
| Public methods | 0 |

## Athena-internal imports

- `modules.tool_bridge`

## Module functions

| Function | Signature | Summary |
|---|---|---|
| `tools_dir` | `def tools_dir(dest=None)` |  |
| `install_tool` | `def install_tool(tool, dest_dir, pinned=False)` |  |
| `verify` | `def verify(dest_dir)` |  |
| `main` | `def main(argv=None)` |  |
