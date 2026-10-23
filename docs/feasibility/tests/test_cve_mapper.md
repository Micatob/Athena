# Feasibility & Plan: `tests/test_cve_mapper.py`

## Overview

CVE/NVD regression suite: 75 network-free tests covering bugs 1,2,4,5,7,8 + shared NVD gate + response closing. Pins the 2026-10-19 CVE fix wave. ~365 lines, 7 classes.

## Feasibility Analysis

### Technical Feasibility
- **Buildable:** Yes — pytest; no network (all mocked)
- **Dependencies:** `modules.cve_mapper` (NVD functions)
- **Complexity:** Medium — CPE matching, version ranges, NVD response parsing
- **Risk:** Low — network-free; deterministic

### Operational Feasibility
- **Deployable:** Yes — `pytest tests/test_cve_mapper.py` (75 tests, all pass)
- **Performance:** Fast — no network; mocked NVD responses
- **Reliability:** 75 tests pin all 8 CVE bugs; regression protection

### Security Feasibility
- **Safe-mode compliant:** Yes — tests only
- **Data handling:** Mock NVD responses; no real CVE data

## Plan

### Current State
- 75 tests: bugs 1 (`_already_fixed` token-anchored regex), 2 (version in product key), 4 (CURATED_DB fake/wrong CVEs — 14 removed), 5 (version-range matching), 7 (`(suspected)` suffix strip), 8 (FD leak `with` block)
- Shared NVD rate gate tests (bugs 3,6)
- Live NVD probe verified: PHP 8.0.30 → 2 CVEs; Apache 2.4.49 → 20 CVEs; Exim 4.100.1 → 0

### Short-term (next session)
- Add tests for `_range_covers` edge cases
- Expand CURATED_DB verification coverage

### Long-term
- NVD API version change tests
- CPE dictionary expansion

### Risks & Mitigations
| Risk | Mitigation |
|------|------------|
| NVD API changes break matching | Tests pinned to fixed behavior; update on NVD changes |
| Curated DB staleness | All 111 entries verified against live NVD; 14 bad removed |

## Related Docs
- Generated code map: `docs/code/tests/test_cve_mapper.md`
- CVE mapper: `docs/code/modules/cve_mapper.md`
- Session: `SESSION_STATE.md` (2026-10-19 CVE/NVD bug-fix)
