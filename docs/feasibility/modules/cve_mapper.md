# Feasibility & Plan: `modules/cve_mapper.py`

## Overview

CVE mapping: fingerprinted technology versions → CVE database lookup (live NVD 2.0 API), CVSS scoring, exploit availability, CISA KEV cross-reference. `split_name_version()` fixes version extraction; CPE `virtualMatchString` first, keyword fallback; 6.2s rate gate (0.6s with `NVD_API_KEY`); `_already_fixed()` drops patched-target CVEs. ~832 lines, 3 classes.

## Feasibility Analysis

### Technical Feasibility
- **Buildable:** Yes — urllib for NVD API; stdlib
- **Dependencies:** `urllib` (stdlib); optional `NVD_API_KEY` env var
- **Complexity:** High — CPE matching, version ranges, NVD API pagination, rate gating
- **Risk:** High — 8 bugs found and fixed against live NVD API; shared rate gate critical

### Operational Feasibility
- **Deployable:** Yes — runs after enumeration/CVE mapping stage
- **Performance:** 6.2s spacing (5 req/30s) without key; 0.6s (50 req/30s) with `NVD_API_KEY`
- **Reliability:** 20s timeout + 1 retry; shared NVD rate gate (`_NVD_LAST`, `nvd_fetch_sync()`) prevents double budget burn

### Security Feasibility
- **Safe-mode compliant:** Yes — CVE lookup is read-only
- **Data handling:** Technology versions sent to NVD API; no target data beyond tech names

## Plan

### Current State
- `split_name_version()` strips `(suspected)` suffix and trailing version copy
- CPE `virtualMatchString` first (exact, then patch-stripped); keyword fallback
- `_already_fixed()` token-anchored regex with `(?![\d.])` guard
- Shared NVD rate gate in `cve_mapper`; `reporting._query_nvd_api_sync` imports `nvd_fetch_sync`
- FD leak fixed: `with` block for urllib response
- 75 network-free regression tests in `test_cve_mapper.py`

### Short-term (next session)
- End-to-end live scan: CVE 2 → 12 on ModSecurity host (verified)
- Add `NVD_API_KEY` to `.env` for 10x CVE phase speed

### Long-term
- CVE exploit availability scoring
- CPE-to-product mapping expansion

### Risks & Mitigations
| Risk | Mitigation |
|------|------------|
| NVD rate limiting / 403s | Shared rate gate; one key per IP; 6.2s default spacing |
| Fabricated/wrong curated CVEs | 14 bad entries removed; all 111 verified against live NVD |
| Version-range false negatives | `_should_drop()` only drops on positive range evidence |

## Related Docs
- Generated code map: `docs/code/modules/cve_mapper.md`
- KEV: `docs/code/modules/kev.md`
- Tests: `docs/code/tests/test_cve_mapper.md`
- CVE/NVD bug-fix session: `SESSION_STATE.md` (2026-10-19)
