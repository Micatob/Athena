# Feasibility & Plan: `modules/graphql_sec.py`

## Overview

GraphQL security: graphql-cop 12 checks, pure Python. Endpoint discovery + introspection + misconfig checks. Never raises. ~76 lines, 0 classes.

## Feasibility Analysis

### Technical Feasibility
- **Buildable:** Yes — aiohttp
- **Dependencies:** `aiohttp`
- **Complexity:** Low — 12 GraphQL-specific checks
- **Risk:** Low — GraphQL introspection is read-only

### Operational Feasibility
- **Deployable:** Yes — part of vulnerability scanning (GraphQL checks)
- **Performance:** Few GraphQL queries per endpoint
- **Reliability:** Never raises; graceful on non-GraphQL endpoints

### Security Feasibility
- **Safe-mode compliant:** Yes — introspection is read-only
- **Data handling:** GraphQL schema introspection; no data modification

## Plan

### Current State
- 12 GraphQL checks (graphql-cop concept)
- Endpoint discovery + introspection + misconfig checks
- Never raises

### Short-term (next session)
- Add GraphQL-specific vulnerability checks (batch attack, DoS)
- Integrate with vulnerability_scanner GraphQL section

### Long-term
- GraphQL schema analysis for sensitive fields
- Automated GraphQL query generation for testing

### Risks & Mitigations
| Risk | Mitigation |
|------|------------|
| Introspection disabled | Endpoint discovery still works; introspection check skipped |
| False positives | GraphQL-specific checks; confirmed by response analysis |

## Related Docs
- Generated code map: `docs/code/modules/graphql_sec.md`
