# Feasibility & Plan: `modules/operation_control.py`

## Overview

Fail-closed operator control (`OperationGate`) with preflight explanations. Enforces: engagement exists & active → scope proof → technique gating → confirmation → rate limiting → audit. ~458 lines, 4 classes.

## Feasibility Analysis

### Technical Feasibility
- **Buildable:** Yes — stdlib
- **Dependencies:** `modules.engagement`, `modules.rate_limiter`, `modules.logging_config`
- **Complexity:** Medium — ordered denial chain; `ToolConfirmationPolicy`
- **Risk:** Low — fail-closed by design; first denial wins

### Operational Feasibility
- **Deployable:** Yes — `--preflight` explains operations before executing
- **Performance:** Negligible — gate checks before any action
- **Reliability:** Every decision written to compliance audit log

### Security Feasibility
- **Safe-mode compliant:** Yes — core safety mechanism
- **Authorization:** `AETHELRED_AUTHORIZATION.txt` required; refreshed hourly
- **Audit:** `authorization_decision` (`AUTHORIZED`/`DENIED`/`REQUIRES_AUTHORIZATION`/`PENDING`) and `scope_decision` (`in_scope`/`blocked_by_scope`/`unverified`)

## Plan

### Current State
- `OperationPlan` + `OperationGate.plan()`/`execute()` with preflight explanation
- `ToolConfirmationPolicy` + hard-guardrail first + RoE overlay (additive)
- Confirmation required for controlled validation, persistence, lateral assessment, cleanup

### Short-term (next session)
- `--confirm-dangerous` Allow/Deny per wave (nuclei, extended tools, auto-exploitation)
- Non-TTY degrades to allow-with-notice

### Long-term
- Approval workflow integration (ticketing, Slack)
- Time-boxed authorizations

### Risks & Mitigations
| Risk | Mitigation |
|------|------------|
| Operator bypasses gate | Fail-closed; no engagement → denied; scope proof required |
| Audit log tampering | Audit logger never propagates to root; best-effort recording |

## Related Docs
- Generated code map: `docs/code/modules/operation_control.md`
- README: `README.md` §Operator control & preflight
