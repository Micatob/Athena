# Feasibility & Plan: `modules/protocol_scanner.py`

## Overview

SMB / SNMP / SMTP enumeration + `ServiceBruteforcer`. ~1063 lines, 16 classes.

## Feasibility Analysis

### Technical Feasibility
- **Buildable:** Yes — socket programming
- **Dependencies:** None external (pure socket)
- **Complexity:** Medium — multiple protocols (SMB/SNMP/SMTP)
- **Risk:** Medium — protocol enumeration on network services

### Operational Feasibility
- **Deployable:** Yes — part of service enumeration phase (SMB 445, SNMP 161, SMTP 25)
- **Performance:** Per-port enumeration; bounded by port count
- **Reliability:** Protocol-specific timeouts; graceful on closed ports

### Security Feasibility
- **Safe-mode compliant:** Yes — enumeration is read-only
- **Authorization:** Engagement-scoped; service enumeration requires scope proof

## Plan

### Current State
- SMB enumeration (port 445); SNMP (161); SMTP (25)
- `ServiceBruteforcer` for service credential testing
- Banners feed CVE mapping (`_service_banner_techs` in athena.py: Exim/Dovecot/OpenSSH/Postfix/Apache/nginx)

### Short-term (next session)
- Service banner version extraction for CVE mapping
- Anonymous access checks (FTP anonymous fix: 2xx only = success)

### Long-term
- Additional protocols (IMAP, POP3, LDAP, RDP)
- Protocol-specific vulnerability checks

### Risks & Mitigations
| Risk | Mitigation |
|------|------------|
| Service enumeration detected by IDS | Rate limiting; stealth profile |
| Protocol fingerprint errors | Best-effort; unknown version = no CVE lookup |

## Related Docs
- Generated code map: `docs/code/modules/protocol_scanner.md`
- Tests: None dedicated (covered by integration tests)
