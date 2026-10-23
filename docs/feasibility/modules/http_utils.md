# Feasibility & Plan: `modules/http_utils.py`

## Overview

Shared HTTP client utilities. ~151 lines, 0 classes.

## Feasibility Analysis

### Technical Feasibility
- **Buildable:** Yes — aiohttp
- **Dependencies:** `aiohttp`
- **Complexity:** Low — HTTP client helpers
- **Risk:** Low — focused utility module

### Operational Feasibility
- **Deployable:** Yes — used by discovery, scanner, and other HTTP-facing modules
- **Performance:** Connection reuse via aiohttp session
- **Reliability:** Circuit breaker on repeated failures

### Security Feasibility
- **Safe-mode compliant:** Yes — HTTP client only
- **Data handling:** No sensitive data in HTTP client itself

## Plan

### Current State
- Shared HTTP client for all Athena HTTP operations
- CookieJar(unsafe=True) for bare-IP host auth sessions (fixes aiohttp cookie drop on IP hosts)

### Short-term (next session)
- Add retry/backoff helpers
- Centralize timeout configuration

### Long-term
- HTTP/2 support
- Connection pooling tuning per profile

### Risks & Mitigations
| Risk | Mitigation |
|------|------------|
| Cookie loss on bare-IP hosts | `CookieJar(unsafe=True)` fix applied |
| Connection exhaustion | aiohttp session reuse; connector limits |

## Related Docs
- Generated code map: `docs/code/modules/http_utils.md`
