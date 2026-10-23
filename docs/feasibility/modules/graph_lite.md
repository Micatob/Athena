# Feasibility & Plan: `modules/graph_lite.py`

## Overview

Athena Lightweight Attack Graph: SQLite MERGE attack graph (`~/.athena/graph.db`). Duplicate writes update, never duplicate. Tenant key = engagement_id. Single source of truth for recon findings. ~210 lines, 1 class.

## Feasibility Analysis

### Technical Feasibility
- **Buildable:** Yes — stdlib sqlite3
- **Dependencies:** None external
- **Complexity:** Low — SQLite schema + MERGE upsert
- **Risk:** Low — graph is local SQLite; no network

### Operational Feasibility
- **Deployable:** Yes — stores recon findings as attack graph nodes/edges
- **Performance:** SQLite local; MERGE upsert efficient
- **Reliability:** Duplicate writes update, never duplicate; tenant isolation by engagement_id

### Security Feasibility
- **Safe-mode compliant:** Yes — local graph store
- **Data handling:** Recon findings only; no credentials

## Plan

### Current State
- SQLite MERGE attack graph; `~/.athena/graph.db`
- Tenant key = engagement_id; multi-tenant isolation
- Recon findings as nodes/edges; graph 71→94 nodes on live scan

### Short-term (next session)
- Graph visualization export
- Cross-scan graph comparison

### Long-term
- Distributed graph (multi-instance)
- Graph-based attack path inference

### Risks & Mitigations
| Risk | Mitigation |
|------|------------|
| Graph DB corruption | SQLite journaling; atomic writes |
| Tenant data leakage | engagement_id tenant isolation; queries scoped per tenant |

## Related Docs
- Generated code map: `docs/code/modules/graph_lite.md`
- README: `README.md` §Info/dev-refs stay in SQLite graph (`~/.athena/graph.db`)
