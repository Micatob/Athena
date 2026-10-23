<!-- GENERATED FILE - DO NOT EDIT BY HAND.
     Regenerate: python scripts/gen_module_docs.py
     Verify:     python scripts/gen_module_docs.py --check -->

# `tests/test_console.py`

> Console colors: plain when piped, colored on a TTY, off with NO_COLOR.

| Stat | Value |
|---|---|
| Source | `tests/test_console.py` |
| Lines | 73 (49 non-blank) |
| SHA-256 | `d631313c474297954bc4140cd5607350291c1d81e5ca9d44d9021d76ba2ef1e9` |
| Classes | 1 |
| Module functions | 8 |
| Public methods | 3 |

## Athena-internal imports

- `modules`

## Classes

### `_Tty` (line 9)

| Method | Signature | Summary |
|---|---|---|
| `isatty` | `def isatty(self)` |  |
| `write` | `def write(self, s)` |  |
| `flush` | `def flush(self)` |  |

## Module functions

| Function | Signature | Summary |
|---|---|---|
| `restore` | `def restore()` |  |
| `test_paint_plain_when_not_tty` | `def test_paint_plain_when_not_tty(restore)` |  |
| `test_paint_colors_on_tty` | `def test_paint_colors_on_tty(monkeypatch, restore)` |  |
| `test_no_color_env_disables` | `def test_no_color_env_disables(monkeypatch, restore)` |  |
| `test_disable_flag_wins_over_tty` | `def test_disable_flag_wins_over_tty(monkeypatch, restore)` |  |
| `test_cprint_passthrough_plain` | `def test_cprint_passthrough_plain(capsys, restore)` |  |
| `test_paint_never_double_colors` | `def test_paint_never_double_colors(monkeypatch, restore)` |  |
| `test_phase_runs_without_error` | `def test_phase_runs_without_error(capsys, restore)` |  |
