# Feasibility & Plan: `modules/os_detector.py`

## Overview

OS fingerprinting. ~267 lines, 1 class.

## Feasibility Analysis

### Technical Feasibility
- **Buildable:** Yes — aiohttp, TCP fingerprinting
- **Dependencies:** `aiohttp`
- **Complexity:** Low — banner analysis + TCP stack fingerprinting
- **Risk:** Low — passive OS detection; no active exploitation

### Operational Feasibility
- **Deployable:** Yes — part of discovery phase
- **Performance:** Negligible — piggybacks on discovery connections
- **Reliability:** OS detection is best-effort; unknown OS is acceptable

### Security Feasibility
- **Safe-mode compliant:** Yes — passive fingerprinting only
- **Data handling:** No data sent beyond normal scan traffic

## Plan

### Current State
- OS fingerprinting via TCP/banner analysis
- Feeds into CVE mapping (OS-specific CVEs)

### Short-term (next session)
- Improve OS detection accuracy with additional fingerprint signatures
- Integrate with service banner parsing (`_service_banner_techs` in athena.py)

### Long-term
- Active OS fingerprinting (nmap-style, optional)
- OS-specific exploit prioritization

### Risks & Mitigations
| Risk | Mitigation |
|------|------------|
| Wrong OS fingerprint → wrong CVEs | OS detection is advisory; CVE mapping uses version-specific data |
| No OS detected | Scan continues without OS context; CVE mapping uses tech versions only |

## Related Docs
- Generated code map: `docs/code/modules/os_detector.md`
- CVE mapper: `docs/code/modules/cve_mapper.md`
