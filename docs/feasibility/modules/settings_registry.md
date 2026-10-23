# Feasibility & Plan: `modules/settings_registry.py`

## Overview

Athena Settings Registry: single description of every tunable — key, type, default, bounds, stealth cap. Derived lists (rate caps, timeouts) are queries over it, never hand-aligned. ~89 lines, 1 class.

## Feasibility Analysis

### Technical Feasibility
- **Buildable:** Yes — stdlib
- **Dependencies:** None external
- **Complexity:** Low — registry pattern
- **Risk:** Low — single source of truth reduces config drift

### Operational Feasibility
- **Deployable:** Yes — `--list-settings` shows all tunables
- **Performance:** Negligible — in-memory registry queries
- **Reliability:** Derived lists computed from registry; no hand-aligned values

### Security Feasibility
- **Safe-mode compliant:** Yes — stealth caps enforced in registry
- **Data handling:** Tunable defaults only; no secrets

## Plan

### Current State
- Single source of truth for all tunables (key/type/default/bounds/stealth cap)
- Derived lists (rate caps, timeouts) computed from registry
- Defaults match new tool caps (sqlmap 150s, dalfox 90s, wafw00f 30s, httpx 60s)

### Short-term (next session)
- `--list-settings` CLI flag
- Registry validation at startup (bounds checking)

### Long-term
- Runtime tunable updates
- Config import/export

### Risks & Mitigations
| Risk | Mitigation |
|------|------------|
| Registry drift from hand-aligned values | Derived lists are queries, never hand-written |
| Invalid tunable values | Bounds checking on registry access |

## Related Docs
- Generated code map: `docs/code/modules/settings_registry.md`
- Tool bridge: `docs/code/modules/tool_bridge.md` (tool caps from registry)
