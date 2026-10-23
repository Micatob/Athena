<!-- GENERATED FILE - DO NOT EDIT BY HAND.
     Regenerate: python scripts/gen_module_docs.py
     Verify:     python scripts/gen_module_docs.py --check -->

# `modules/console.py`

> Terminal colors for Athena console output Windows-safe via colorama (wraps stdout so ANSI works in conhost and PowerShell).  Colors apply ONLY when stdout is a real terminal — piped output (``> fullscan.txt``), pytest ...

| Stat | Value |
|---|---|
| Source | `modules/console.py` |
| Lines | 150 (96 non-blank) |
| SHA-256 | `592ab5f1092c54830e040a99b55709ae7b7b0b115766131bd5eddfd2477d97a8` |
| Classes | 0 |
| Module functions | 12 |
| Public methods | 0 |

## Module functions

| Function | Signature | Summary |
|---|---|---|
| `disable` | `def disable() -> None` | Turn colors off (``--no-color``) |
| `enable` | `def enable() -> None` | Turn colors back on |
| `enabled` | `def enabled(file=None) -> bool` | Colors only on a real terminal, never in pipes/files/tests |
| `paint` | `def paint(text: str, file=None) -> str` | Color Athena's ``[+]``/``[!]``/``[*]`` markers, status keywords and CVE ids. Plain text (or already-colored text) passes through untouched |
| `cprint` | `def cprint(*args, sep: str=' ', end: str='\n', **kwargs) -> None` | Drop-in ``print`` replacement that paints Athena markers Accepts the same call shapes as ``print`` (``sep``/``end``/``file``/ ``flush`` pass through); only the text content is painted |
| `phase` | `def phase(title: str) -> None` | Cyan ``===`` banner for scan phase headers |
| `ok` | `def ok(text: str) -> str` | Green string (safe to pass to plain ``print`` or ``cprint``) |
| `good` | `def good(text: str) -> str` | Bright-bold green string for verified wins |
| `warn` | `def warn(text: str) -> str` | Yellow string |
| `bad` | `def bad(text: str) -> str` | Bright-bold red string |
| `info` | `def info(text: str) -> str` | Cyan string |
| `dim` | `def dim(text: str) -> str` | Dim string |
