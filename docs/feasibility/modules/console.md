# Feasibility & Plan: `modules/console.py`

## Overview

Terminal colors for Athena console output. colorama-based; auto-off when piped/pytest/`--no-color`/`NO_COLOR`. Marker/keyword/CVE painting; `cprint()` drop-in; `phase()` cyan banners; `ok/good/warn/bad/info/dim`. ~150 lines, 0 classes.

## Feasibility Analysis

### Technical Feasibility
- **Buildable:** Yes — colorama (optional); degrades to plain text
- **Dependencies:** `colorama` (optional; plain text fallback)
- **Complexity:** Low — ANSI color wrapping
- **Risk:** Low — console output only; no scan logic

### Operational Feasibility
- **Deployable:** Yes — `print()` → `cprint()` across `athena.py`, `discovery.py`, `bruteforce.py`, `hidden_asset_scanner.py`, `vulnerability_scanner.py`
- **Performance:** Negligible
- **Reliability:** Auto-detects TTY; `--no-color` flag; `NO_COLOR` env var

### Security Feasibility
- **Safe-mode compliant:** Yes — console output only
- **Data handling:** Post-payload prints kept raw (copy-paste safety)

## Plan

### Current State
- `cprint()` drop-in replacement for `print()`
- `con.phase()` cyan banners for phase starts
- `ok/good/warn/bad/info/dim` severity-styled output
- `--no-color` Display flag in `main()`
- Auto-off when piped (`> fullscan.txt`), under pytest, or `NO_COLOR`

### Short-term (next session)
- Extend `cprint()` to remaining modules with raw `print()`
- Add color to report summary lines

### Long-term
- Structured console output (JSON lines option)
- Progress bars with color

### Risks & Mitigations
| Risk | Mitigation |
|------|------------|
| ANSI codes break piped output | Auto-off when not a TTY; `--no-color` flag |
| Color hides important info | `warn`/`bad` styles reserved for actionable items |

## Related Docs
- Generated code map: `docs/code/modules/console.md`
- Tests: `docs/code/tests/test_console.md`
