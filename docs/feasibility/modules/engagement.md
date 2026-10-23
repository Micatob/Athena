# Feasibility & Plan: `modules/engagement.py`

## Overview

Fail-closed engagement & scope abstraction for authorized security assessments. Hostname/subdomain/IP/CIDR/URL scope matching; exclusion precedence; technique gating (allow/restrict lists). ~648 lines, 7 classes.

## Feasibility Analysis

### Technical Feasibility
- **Buildable:** Yes — stdlib (ipaddress, urllib.parse)
- **Dependencies:** None external
- **Complexity:** Medium — scope rules, exclusion precedence, CIDR matching
- **Risk:** Low — deterministic scope decisions

### Operational Feasibility
- **Deployable:** Yes — `--scope-file` / `--engagement-id` bind operations to an engagement
- **Performance:** Negligible — scope check is string/ip matching
- **Reliability:** Fail-closed; unknown target → denied

### Security Feasibility
- **Safe-mode compliant:** Yes — authorization gate
- **Scope proof:** Reachability is never authorization; target must be provably in scope

## Plan

### Current State
- Fail-closed behavior: no engagement / unknown target → denied
- Hostname/subdomain/IP/CIDR/URL scope matching
- Exclusion precedence; technique allow/restrict lists
- `AD_HOC_TECHNIQUES` for CLI ad-hoc engagements

### Short-term (next session)
- `_resolve_exploitation_engagement` passes `AD_HOC_TECHNIQUES + [exploitation]` for scan-time ad-hoc
- Post-exploitation call sites unchanged

### Long-term
- Engagement templates (OWASP, PTES, NIST)
- Multi-engagement support per target

### Risks & Mitigations
| Risk | Mitigation |
|------|------------|
| Out-of-scope exploitation | Fail-closed gate; technique must be allowed by engagement |
| CIDR matching errors | `ipaddress` module; tested against IPv4/IPv6 |

## Related Docs
- Generated code map: `docs/code/modules/engagement.md`
- Tests: `docs/code/tests/test_engagement.md`
