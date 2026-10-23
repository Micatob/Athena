# Feasibility & Plan: `plugins/dns_enum.py`

## Overview

DNS enumeration plugin. ~134 lines, 1 class.

## Feasibility Analysis

### Technical Feasibility
- **Buildable:** Yes — DNS resolution
- **Dependencies:** `dns.resolver` (dnspython) or stdlib socket
- **Complexity:** Low — DNS record enumeration
- **Risk:** Low — passive DNS queries

### Operational Feasibility
- **Deployable:** Yes — `python athena.py --list-plugins`; `loader.run_plugin('dns_enum', target)`
- **Performance:** DNS queries; bounded by record count
- **Reliability:** DNS failures degrade gracefully

### Security Feasibility
- **Safe-mode compliant:** Yes — passive DNS enumeration
- **Data handling:** Domain names only

## Plan

### Current State
- DNS enumeration plugin; auto-discovered by PluginLoader

### Short-term (next session)
- Add additional DNS record types (CAA, PTR, SRV)
- DNS security checks (SPF/DMARC/DKIM validation)

### Long-term
- DNS zone transfer attempts (authorized only)
- DNS-based subdomain enumeration

### Risks & Mitigations
| Risk | Mitigation |
|------|------------|
| DNS rate limiting | Bounded queries; resolver timeouts |
| DNS amplification | Read-only queries; no amplification |

## Related Docs
- Generated code map: `docs/code/plugins/dns_enum.md`
- Plugin system: `docs/code/modules/plugin_system.md`
