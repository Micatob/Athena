# Feasibility & Plan: `modules/kev.py`

## Overview

CISA Known Exploited Vulnerabilities (KEV) enrichment. Canonical feed URL; 24h local cache (`.athena_kev_cache.json`, gitignored, offline-safe); exact case-insensitive CVE-ID match; `annotate_cve_results()` flags `kev/kev_due_date/kev_name` in place + summary counts. Never raises. ~203 lines, 0 classes.

## Feasibility Analysis

### Technical Feasibility
- **Buildable:** Yes — urllib + stdlib json
- **Dependencies:** `urllib` (stdlib); local cache file
- **Complexity:** Low — feed fetch + exact match + annotation
- **Risk:** Low — never raises; degrades offline

### Operational Feasibility
- **Deployable:** Yes — runs after CVE mapping; `--no-kev` to skip
- **Performance:** 24h cache; offline-safe when cached
- **Reliability:** Never raises; missing feed = skip silently

### Security Feasibility
- **Safe-mode compliant:** Yes — KEV lookup is read-only
- **Data handling:** CVE IDs sent to CISA feed; no target data

## Plan

### Current State
- `annotate_cve_results()`: flags `kev`, `kev_due_date`, `kev_name` on CVE results
- Summary counts for KEV-listed CVEs
- 24h local cache in `.athena_kev_cache.json` (gitignored)
- Offline-safe: cached data used when network unavailable

### Short-term (next session)
- KEV badges `[KEV - exploited in the wild]` in JSON/HTML reports
- Verify cache invalidation after 24h

### Long-term
- KEV due-date prioritization in remediation
- Multiple KEV feed sources

### Risks & Mitigations
| Risk | Mitigation |
|------|------------|
| CISA feed unavailable | 24h cache; offline-safe degradation |
| Cache staleness | 24h TTL; re-fetch on expiry |

## Related Docs
- Generated code map: `docs/code/modules/kev.md`
- CVE mapper: `docs/code/modules/cve_mapper.md`
- README: `README.md` §CISA KEV enrichment
