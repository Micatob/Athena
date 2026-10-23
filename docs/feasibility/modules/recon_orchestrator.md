# Feasibility & Plan: `modules/recon_orchestrator.py`

## Overview

Athena Recon Orchestrator: fan-out/fan-in `omega_recon()` — runs independent recon tools concurrently, converges, merges into `graph_lite`. Every tool: timeout + never-raise + structured status. Missing dependency = skip line. ~122 lines, 0 classes.

## Feasibility Analysis

### Technical Feasibility
- **Buildable:** Yes — asyncio + asyncio.gather
- **Dependencies:** `modules.graph_lite`; optional external recon tools
- **Complexity:** Low — fan-out/fan-in pattern
- **Risk:** Low — never-raise; missing dep = skip

### Operational Feasibility
- **Deployable:** Yes — Omega recon stage after discovery
- **Performance:** Concurrent tool execution; bounded by `asyncio.gather`
- **Reliability:** Timeout + never-raise; structured status per tool

### Security Feasibility
- **Safe-mode compliant:** Yes — recon orchestration is read-only
- **Data handling:** Results merged into graph_lite (local SQLite)

## Plan

### Current State
- `omega_recon()` fan-out/fan-in recon orchestration
- Per-tool: timeout + never-raise + structured status
- Missing dependency = skip line (not crash)
- Evidence-only merge into vulnerabilities

### Short-term (next session)
- `--no-omega`/`--omega-tools` CLI flags (aliases kept for backward compat)
- Recon-pack findings carry `origin` (vhost Host-header re-probe)

### Long-term
- Additional recon tools (nmap, masscan — optional)
- Recon tool result correlation

### Risks & Mitigations
| Risk | Mitigation |
|------|------------|
| One slow tool blocks recon | Per-tool timeout; `asyncio.gather` with return_exceptions |
| Missing tool crashes scan | Missing dependency = skip line; scan continues |

## Related Docs
- Generated code map: `docs/code/modules/recon_orchestrator.md`
- Graph lite: `docs/code/modules/graph_lite.md`
- README: `README.md` §Athena recon pack
