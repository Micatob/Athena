# Feasibility & Plan: `modules/logging_config.py`

## Overview

Logging Configuration: console logging + PCI/GDPR audit logger. `setup_logging()` configures root logger with file + console handlers. `AuditLogger` — structured GDPR/PCI compliance audit trail (single-line JSON events). ~572 lines, 6 classes.

## Feasibility Analysis

### Technical Feasibility
- **Buildable:** Yes — stdlib logging
- **Dependencies:** None external
- **Complexity:** Medium — audit logger with structured schema; file rotation
- **Risk:** Low — logging is safety/instrumentation layer

### Operational Feasibility
- **Deployable:** Yes — `LOG_FILE` / `AUDIT_LOG_FILE` env vars; `PCI_AUDIT_ENABLED` / `GDPR_LOGGING_ENABLED`
- **Performance:** Negligible — structured JSON lines
- **Reliability:** Audit failures never break operations (best-effort); audit logger never propagates to root

### Security Feasibility
- **Safe-mode compliant:** Yes — logging is safety mechanism
- **Audit fields:** operator, engagement_id, target, module, action, timestamp, result, authorization_decision, scope_decision, evidence_ref, details

## Plan

### Current State
- `setup_logging()` — root logger with file + console handlers
- `AuditLogger` — structured GDPR/PCI compliance audit trail
- `audit_operation()` helper — writes full schema or falls back to `log_action`
- `log_action`, `log_data_access`, `log_consent`, `log_scope_change`, `log_pci_event`

### Short-term (next session)
- Fix `modules/logging_config.py` (modified by someone else — not part of feasibility docs work)
- Daily log rotation with 90-day retention

### Long-term
- Centralized log shipping (ELK/Splunk)
- Log integrity verification (hash chains)

### Risks & Mitigations
| Risk | Mitigation |
|------|------------|
| Audit log tampering | Audit logger never propagates to root; best-effort |
| Log file growth | Daily rotation; 90-day retention config |

## Related Docs
- Generated code map: `docs/code/modules/logging_config.md`
- Tests: `docs/code/tests/test_logging.md`
- README: `README.md` §Logging & auditability
