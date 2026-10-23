# Feasibility & Plan: `modules/vhost_sni.py`

## Overview

VHost/SNI enumeration: dual-layer curl-only logic ported to aiohttp. L7 Host-header overrides compared to baseline. CDN catch-all guard via control names. Never raises. ~85 lines, 0 classes.

## Feasibility Analysis

### Technical Feasibility
- **Buildable:** Yes — aiohttp
- **Dependencies:** `aiohttp`
- **Complexity:** Low — Host-header comparison + baseline
- **Risk:** Low — passive enumeration; CDN catch-all guard prevents false positives

### Operational Feasibility
- **Deployable:** Yes — part of discovery/vhost enumeration phase
- **Performance:** Few HTTP requests with different Host headers
- **Reliability:** Never raises; CDN catch-all guard via control names

### Security Feasibility
- **Safe-mode compliant:** Yes — passive Host-header probing
- **Data handling:** Host header values only; no target data

## Plan

### Current State
- L7 Host-header overrides compared to baseline
- CDN catch-all guard via control names
- Never raises

### Short-term (next session)
- Add virtual host discovery from certificate SANs
- Integrate with subdomain_takeover findings

### Long-term
- VHost-based attack surface mapping
- CDN-specific vhost enumeration

### Risks & Mitigations
| Risk | Mitigation |
|------|------------|
| CDN catch-all false positives | Control names guard drops CDN-caught responses |
| Host-header injection | Read-only comparison; no modification |

## Related Docs
- Generated code map: `docs/code/modules/vhost_sni.md`
