# Feasibility & Plan: `modules/discovery.py`

## Overview

Phase 1 recon: URL crawling, recursive content discovery, subdomain brute-force, port scanning, technology/OS fingerprinting, DNS/TLS inspection, directory/enumeration/secret-leakage checks. Integrates hidden-asset scanner and external tool enrichment. ~3059 lines, 1 class.

## Feasibility Analysis

### Technical Feasibility
- **Buildable:** Yes — asyncio + aiohttp, pure Python
- **Dependencies:** `aiohttp`, `modules/hidden_asset_scanner`, `modules/tool_bridge`
- **Complexity:** High — largest module in the codebase; many discovery sub-tasks
- **Risk:** High — surface area for bugs; wildcard baseline, 403 filtering, dir-listing guards all require live-target tuning

### Operational Feasibility
- **Deployable:** Yes — `python athena.py -m discovery` runs recon only
- **Performance:** Discovery 167s→82s on live ModSecurity host after optimizations
- **Reliability:** `resolve_host` with retries, `_discovery_health` + PARTIAL-run banner; WAF-aware rate tuning

### Security Feasibility
- **Safe-mode compliant:** Yes — read-only recon; no exploitation
- **Data handling:** Discovered URLs/technologies feed scanner; no credentials stored

## Plan

### Current State
- Wildcard baseline (3-probe dual + block heuristic)
- 403 filtered-not-confirmed; strict dir-listing + strict env checks
- SPA tech gating, tech normalize, second-pass 14/14
- Hidden-asset scanner integrated (backup files, hidden dirs, misconfigs)
- External tools: httpx enrichment folds unseen tech into CVE mapping

### Short-term (next session)
- Uniform-403 clustering heuristic refinement
- Dir-listing host cap tuning
- LDAP/redirect live negative test

### Long-term
- Passive DNS sources (crt.sh, VirusTotal) without API keys
- Subdomain takeover live-drop verdicts

### Risks & Mitigations
| Risk | Mitigation |
|------|------------|
| WAF blocks discovery traffic | Profile-based rate limits (balanced 150/stealth 50); stealth mode |
| False dir-listing positives | Strict title + 200 + per-host once + cap 3 |

## Related Docs
- Generated code map: `docs/code/modules/discovery.md`
- Hidden asset scanner: `docs/code/modules/hidden_asset_scanner.md`
