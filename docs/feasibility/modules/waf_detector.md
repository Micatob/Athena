# Feasibility & Plan: `modules/waf_detector.py`

## Overview

Native WAF detection — runs FIRST, before discovery/scanning/bruteforce. Fingerprints WAF from plain HTTP responses (no binary dependency). wafw00f used when installed for richer fingerprint, but Athena must not depend on it. `detect_waf()` split into `_detect_inner()` and never raises (`verdict: unknown` fallback). ~262 lines, 0 classes.

## Feasibility Analysis

### Technical Feasibility
- **Buildable:** Yes — aiohttp, regex
- **Dependencies:** `aiohttp`; optional `wafw00f` binary
- **Complexity:** Low — header/body fingerprint matching
- **Risk:** Low — bad regex fixed (`blazingfast|??` → `nothing to repeat`); `re.search` hardened

### Operational Feasibility
- **Deployable:** Yes — runs at PHASE 0 before all other scan stages
- **Performance:** Single request fingerprint; negligible overhead
- **Reliability:** Never raises; `verdict: unknown` fallback

### Security Feasibility
- **Safe-mode compliant:** Yes — read-only WAF probing
- **WAF awareness:** Auto-tunes rate + bypass payloads based on WAF verdict

## Plan

### Current State
- WAF fingerprinting from HTTP responses (headers + body)
- wafw00f integration when installed (richer fingerprint)
- `detect_waf()` never raises; `verdict: unknown` fallback
- WAF gate auto-tunes to low-rate + bypass payloads

### Short-term (next session)
- Verify regex hardening on live targets
- Add new WAF signatures (Cloudflare, Akamai, ModSecurity, Sucuri, etc.)

### Long-term
- WAF-specific bypass payload library
- Adaptive rate limiting per WAF type

### Risks & Mitigations
| Risk | Mitigation |
|------|------------|
| WAF regex crash | Fixed `blazingfast|??` bad regex; `re.search` hardened |
| WAF misidentification | `verdict: unknown` fallback; wafw00f confirmation when available |

## Related Docs
- Generated code map: `docs/code/modules/waf_detector.md`
- Tool bridge: `docs/code/modules/tool_bridge.md` (wafw00f adapter)
