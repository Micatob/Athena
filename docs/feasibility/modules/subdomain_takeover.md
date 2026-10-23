# Feasibility & Plan: `modules/subdomain_takeover.py`

## Overview

Subdomain takeover (Subjack/BadDNS concept, pure Python). DNS-first fingerprints + HTTP confirm. Verdicts: confirmed/likely/manual_review. A live claimed resource (2xx + cert names host) DROPS the candidate. ~94 lines, 0 classes.

## Feasibility Analysis

### Technical Feasibility
- **Buildable:** Yes — DNS + HTTP
- **Dependencies:** `aiohttp`; DNS resolution
- **Complexity:** Low — DNS fingerprint + HTTP confirm
- **Risk:** Low — detection only; no exploitation

### Operational Feasibility
- **Deployable:** Yes — part of discovery/recon phase
- **Performance:** Few DNS + HTTP requests per subdomain
- **Reliability:** Live claimed resource (2xx + cert names host) drops candidate (reduces false positives)

### Security Feasibility
- **Safe-mode compliant:** Yes — detection only
- **Data handling:** Subdomain names only; no target data beyond DNS

## Plan

### Current State
- DNS-first fingerprints + HTTP confirm
- Verdicts: confirmed/likely/manual_review
- Live claimed resource drops candidate (anti-false-positive)

### Short-term (next session)
- Add additional takeover fingerprints (GitHub Pages, Heroku, S3, Azure)
- Live-drop verdicts for claimed resources

### Long-term
- Automated takeover claim (operator-authorized only)
- Takeover monitoring (periodic re-check)

### Risks & Mitigations
| Risk | Mitigation |
|------|------------|
| False takeover positives | Live claimed resource check drops candidate |
| Unauthorized takeover claims | Detection only; no claiming without authorization |

## Related Docs
- Generated code map: `docs/code/modules/subdomain_takeover.md`
