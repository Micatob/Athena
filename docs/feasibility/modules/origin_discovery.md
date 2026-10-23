# Feasibility & Plan: `modules/origin_discovery.py`

## Overview

Origin discovery (CDN/WAF unmasking, fail-closed). Passive pivots (SPF/MX/SAN/favicon) + direct-fetch confirm: 60% HTML + 25% cert + 15% headers scoring. Never raises. SSRF-guarded. ~107 lines, 0 classes.

## Feasibility Analysis

### Technical Feasibility
- **Buildable:** Yes — aiohttp, DNS
- **Dependencies:** `aiohttp`; DNS resolution
- **Complexity:** Low — passive pivot + scoring
- **Risk:** Low — passive discovery only

### Operational Feasibility
- **Deployable:** Yes — part of discovery/recon phase
- **Performance:** Few HTTP requests per target
- **Reliability:** Never fails; SSRF-guarded

### Security Feasibility
- **Safe-mode compliant:** Yes — passive origin discovery
- **SSRF guard:** Prevents SSRF via origin discovery requests

## Plan

### Current State
- Passive pivots: SPF/MX/SAN/favicon
- Direct-fetch confirm with weighted scoring (60% HTML + 25% cert + 15% headers)
- Never raises; SSRF-guarded (60/25/15)

### Short-term (next session)
- Verify SSRF guard on all origin discovery code paths
- Add additional passive pivots (certificate transparency, ASN)

### Long-term
- CDN-specific origin detection (Cloudflare, Akamai, Fastly)
- Origin IP reputation integration

### Risks & Mitigations
| Risk | Mitigation |
|------|------------|
| SSRF via origin discovery | SSRF-guarded; validate target before fetching |
| False origin identification | Weighted scoring; multiple pivot confirmation |

## Related Docs
- Generated code map: `docs/code/modules/origin_discovery.md`
- Bandit: B324 md5 resolved with `usedforsecurity=False` (body fingerprint)
