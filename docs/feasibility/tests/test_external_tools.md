# Feasibility & Plan: `tests/test_external_tools.py`

## Overview

Tests for sqlmap/dalfox/wafw00f/httpx adapters + CISA KEV enrichment. Everything runs against fakes: no binary executed, no network touched. 34 tests (45 including tool_bridge additions). ~636 lines, 0 classes.

## Feasibility Analysis

### Technical Feasibility
- **Buildable:** Yes — pytest + aioresponses
- **Dependencies:** `modules.tool_bridge`, `modules.kev`
- **Complexity:** Medium — per-tool parser tests + degradation + httpx collision
- **Risk:** Low — all faked; no real binaries or network

### Operational Feasibility
- **Deployable:** Yes — `pytest tests/test_external_tools.py tests/test_tool_bridge.py -q`
- **Performance:** Fast — mocked subprocess + network
- **Reliability:** Hermetic; dev-box installs don't leak into unit tests

### Security Feasibility
- **Safe-mode compliant:** Yes — tests verify safe degradation
- **Data handling:** Mock tool output; no real target data

## Plan

### Current State
- 34 tests: parsers (sqlmap clean-miss, dalfox V-only, wafw00f INFO, httpx recon-only), degradation/skip flags, httpx collision, CLI defaults, httpx enrichment, HTML rows, KEV index/annotate/offline
- 5 new tests: exit-2 envelope/failed, notice tone, reachable true/false via aioresponses (tool_bridge)
- 2 updated: exit-1 empty without envelope is now `failed`; R-only envelope clean + R-only-with-stderr-warning clean

### Short-term (next session)
- Add sqlmap broken-launch unavailable test
- Two-timeout circuit breaker test for dalfox fan-out

### Long-term
- ffuf integration tests (when ffuf added)
- Live tool install verification tests

### Risks & Mitigations
| Risk | Mitigation |
|------|------------|
| Dev-box tool installs leak into tests | Hermetic mocks; `_sqlmap_entry_point`, PD-httpx candidate mocked |
| External tool behavior changes | Parser tests pinned to envelope format; degradation tested |

## Related Docs
- Generated code map: `docs/code/tests/test_external_tools.md`
- Tool bridge: `docs/code/modules/tool_bridge.md`
- KEV: `docs/code/modules/kev.md`
