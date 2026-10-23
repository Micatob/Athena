# Feasibility & Plan: `modules/tool_bridge.py`

## Overview

Adapters for external security tools (nuclei, sqlmap, dalfox, wafw00f, httpx; ffuf intentionally not integrated). Four rules: clean degradation, evidence only, no shell (argv lists), bounded (timeout/findings cap/rate limit). ~1459 lines, 0 classes.

## Feasibility Analysis

### Technical Feasibility
- **Buildable:** Yes — `asyncio.create_subprocess_exec` (no shell)
- **Dependencies:** Optional external binaries (nuclei, sqlmap, dalfox, wafw00f, httpx)
- **Complexity:** High — per-tool adapters with output parsing, timeout, degradation
- **Risk:** Medium — external tool behavior varies; launch failures handled gracefully

### Operational Feasibility
- **Deployable:** Yes — `python scripts/install_tools.py` installs engines; `--list-tools` shows status
- **Performance:** Bounded timeouts (sqlmap 150s, dalfox 90s, wafw00f 30s, httpx 60s)
- **Reliability:** Missing binary = structured status + one console line, never a crash; launch failure = `unavailable` + reinstall hint

### Security Feasibility
- **Safe-mode compliant:** Yes — external tools run within safe-mode bounds
- **No shell:** argv lists to `create_subprocess_exec`; target strings never interpreted as shell syntax

## Plan

### Current State
- `run_sqlmap` (1 URL, `--level 1 --risk 1`, 150s): one CRITICAL per injectable `Parameter:` block
- `run_dalfox` (up to 10 URLs, 90s): envelope-first; only `V` results kept (HIGH); exit-2 envelope = executed with reason
- `run_wafw00f` (30s): WAF hit = one INFO tuning finding
- `run_httpx` (60s, `-json -tech-detect`): zero vuln findings; host records for recon enrichment
- `_LAUNCH_FAILURE_MARKERS` / `_is_launch_failure()` shared across all tools
- httpx collision guard: Python httpx vs ProjectDiscovery httpx detected before running

### Short-term (next session)
- Fix sqlmap shim (embeds absolute `sys.executable`; not bare `python`)
- Two-timeout circuit breaker for dalfox fan-out

### Long-term
- ffuf integration (deferred; locked by test)
- Additional external tools (nmap skipped — Kali-native)

### Risks & Mitigations
| Risk | Mitigation |
|------|------------|
| External tool crash kills scan | Per-tool error isolation; clean degradation |
| Target string as shell injection | argv lists; no shell interpretation |
| httpx binary collision | `_httpx_is_pd()` probe; collision → `unavailable` with actionable reason |

## Related Docs
- Generated code map: `docs/code/modules/tool_bridge.md`
- Installer: `docs/code/scripts/install_tools.md`
- Tests: `docs/code/tests/test_external_tools.md`, `docs/code/tests/test_tool_bridge.md`
- README: `README.md` §External tool bridge
