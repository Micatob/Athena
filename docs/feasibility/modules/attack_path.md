# Feasibility & Plan: `modules/attack_path.py`

## Overview

Athena Attack-Path Engine: deterministic relationship graph connecting users, hosts, services, applications, networks, credentials, vulnerabilities, security boundaries and access sessions. Node/edge creation, BFS path discovery, confirmed-only reachability, serialization round-trip. ~422 lines, 6 classes.

## Feasibility Analysis

### Technical Feasibility
- **Buildable:** Yes — stdlib (graph algorithms)
- **Dependencies:** None external
- **Complexity:** Medium — graph construction, BFS, serialization
- **Risk:** Low — deterministic; no guessing

### Operational Feasibility
- **Deployable:** Yes — used by AI integration for attack-path reasoning
- **Performance:** BFS linear in graph size
- **Reliability:** Confirmed-only reachability (no speculative paths)

### Security Feasibility
- **Safe-mode compliant:** Yes — graph analysis is read-only
- **Data handling:** No data sent externally; local graph only

## Plan

### Current State
- Node/edge creation; missing-endpoint rejection (fail-closed)
- Edge dedup / upsert; BFS path discovery
- Serialization round-trip; graph persistence

### Short-term (next session)
- Integrate attack-path output into report executive summary
- Add confirmed-only reachability filtering

### Long-term
- Attack-path visualization (graph export)
- Multi-target attack-chain correlation

### Risks & Mitigations
| Risk | Mitigation |
|------|------------|
| Over-permissive reachability | Confirmed-only; no speculative paths |
| Graph size growth | Bounded by scan findings; dedup on edges |

## Related Docs
- Generated code map: `docs/code/modules/attack_path.md`
- Tests: `docs/code/tests/test_attack_path.md`
