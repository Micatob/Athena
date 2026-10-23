# Feasibility & Plan: `tests/conftest.py`

## Overview

Shared pytest fixtures for Athena test suite: `mock_env` (mandatory env vars), `app_client` (Flask test client with mocked API key), `clean_config`, aiohttp 3.14 shim (injects null `stream_writer` into `ClientResponse.__init__` when aioresponses omits it). ~222 lines, 1 class.

## Feasibility Analysis

### Technical Feasibility
- **Buildable:** Yes — pytest + aiohttp + aioresponses
- **Dependencies:** `pytest`, `pytest-asyncio`, `aioresponses`, `aiohttp`
- **Complexity:** Medium — fixture management + async test setup + aiohttp shim
- **Risk:** Medium — aiohttp 3.14 + aioresponses 0.7.9 incompatibility requires shim

### Operational Feasibility
- **Deployable:** Yes — `pytest tests/` runs full suite
- **Performance:** Test-only shim; no production impact
- **Reliability:** Hermetic fixtures; no network; tmp `ATHENA_DB_PATH` for scan_store tests

### Security Feasibility
- **Safe-mode compliant:** Yes — test fixtures only
- **Data handling:** Mock env vars; no real keys in tests

## Plan

### Current State
- `mock_env`, `app_client`, `clean_config` fixtures
- aiohttp 3.14 shim: null `stream_writer` for aioresponses compatibility
- Hermetic `.env` mocks for ai_integration tests
- tmp `ATHENA_DB_PATH` to avoid polluting operator's real DB

### Short-term (next session)
- Remove aiohttp shim when aioresponses ships upstream fix
- Add async test plugin for pytest-asyncio mode warnings

### Long-term
- Test performance optimization (suite ~217s)
- Parallel test execution (pytest-xdist)

### Risks & Mitigations
| Risk | Mitigation |
|------|------------|
| aiohttp/aioresponses incompatibility | Test-only shim; documented for removal |
| Test pollution of real DB | tmp `ATHENA_DB_PATH` in fixtures |

## Related Docs
- Generated code map: `docs/code/tests/conftest.md`
- CI: `.github/workflows/ci.yml` (3-Python matrix)
