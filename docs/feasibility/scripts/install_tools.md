# Feasibility & Plan: `scripts/install_tools.py`

## Overview

Install Athena's optional external engines (GitHub-safe). Downloads official release archives at install time into per-user tools dir (`%LOCALAPPDATA%\Programs\athena-tools` Windows / `~/.local/bin` Linux). Nothing binary committed. ~324 lines, 0 classes.

## Feasibility Analysis

### Technical Feasibility
- **Buildable:** Yes — urllib + zipfile/tarfile
- **Dependencies:** `urllib` (stdlib); network for downloads
- **Complexity:** Medium — archive extraction, binary verification, shim generation
- **Risk:** Medium — downloads from GitHub; hash verification needed

### Operational Feasibility
- **Deployable:** Yes — `python scripts/install_tools.py` / `--verify-only` / `--only <tool>`
- **Performance:** Download + extract; one-time per tool
- **Reliability:** Failed installs reported honestly; `--verify-only` checks without downloading

### Security Feasibility
- **Safe-mode compliant:** Yes — installer is operator-run; no target interaction
- **Data handling:** No target data; downloads public releases only

## Plan

### Current State
- Installs nuclei, dalfox, ProjectDiscovery httpx, sqlmap + pip install wafw00f
- Shim embeds absolute `sys.executable` (not bare `python`)
- `verify()` reports Python-httpx vs PD-httpx collision honestly
- Stray-file repair: tree-not-file extraction order; verifies entry point

### Short-term (next session)
- SHA256 verification of downloaded archives
- Offline install mode (pre-downloaded archives)

### Long-term
- Auto-update check for installed tools
- Tool version pinning

### Risks & Mitigations
| Risk | Mitigation |
|------|------------|
| Malicious GitHub release | SHA256 verification planned; official releases only |
| `sqlmap.cmd` shim breakage | Direct `sys.executable + sqlmap/sqlmap.py` entry point |

## Related Docs
- Generated code map: `docs/code/scripts/install_tools.md`
- Tool bridge: `docs/code/modules/tool_bridge.md`
- README: `README.md` §Installing the engines
