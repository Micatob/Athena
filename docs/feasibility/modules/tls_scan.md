# Feasibility & Plan: `modules/tls_scan.py`

## Overview

TLS scan: captures issuer/SAN/validity without extra dependencies. Never raises. ~53 lines, 0 classes.

## Feasibility Analysis

### Technical Feasibility
- **Buildable:** Yes — stdlib ssl
- **Dependencies:** None external (`ssl` module)
- **Complexity:** Low — TLS certificate parsing
- **Risk:** Low — passive TLS inspection

### Operational Feasibility
- **Deployable:** Yes — part of discovery/TLS inspection phase
- **Performance:** Single TLS handshake per target
- **Reliability:** Never raises; graceful on TLS errors

### Security Feasibility
- **Safe-mode compliant:** Yes — passive TLS inspection
- **Data handling:** Certificate metadata only (issuer/SAN/validity)

## Plan

### Current State
- Captures TLS issuer, SAN, validity
- Never raises; graceful on errors

### Short-term (next session)
- Add TLS version/cipher suite detection
- Certificate expiration alerts

### Long-term
- Certificate transparency log lookup
- TLS misconfiguration checks (weak ciphers, expired certs)

### Risks & Mitigations
| Risk | Mitigation |
|------|------------|
| TLS handshake failure | Never raises; scan continues without TLS data |
| Self-signed certs | Reported as-is; no false positives |

## Related Docs
- Generated code map: `docs/code/modules/tls_scan.md`
