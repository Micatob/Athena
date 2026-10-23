# Feasibility & Plan: `modules/hard_guardrail.py`

## Overview

Athena Hard Guardrail + Rules of Engagement (RoE): deterministic, non-disableable block for gov/mil/edu/int + operator denylist. RoE binds targets, exclusions, allowed techniques, time window, rate limits. ~114 lines, 1 class.

## Feasibility Analysis

### Technical Feasibility
- **Buildable:** Yes — stdlib + json (RoE file)
- **Dependencies:** None external
- **Complexity:** Low — allow/deny list matching
- **Risk:** Low — guardrail is safety mechanism; fail-closed

### Operational Feasibility
- **Deployable:** Yes -- `--roe-file` flag; binds to operation_control
- **Performance:** Negligible — list matching per operation
- **Reliability:** Non-disableable; fail-closed by design

### Security Feasibility
- **Safe-mode compliant:** Yes — core safety mechanism
- **RoE:** Blocks gov/mil/edu/int domains; operator denylist

## Plan

### Current State
- Hard guardrail block for gov/mil/edu/int + operator denylist
- RoE binds targets, exclusions, allowed techniques, time window, rate limits
- Additive to operation_control (old tests green)

### Short-term (next session)
- `--roe-file` CLI flag wiring
- RoE validation at startup

### Long-term
- RoE templates (PCI-DSS, GDPR, NIST)
- Dynamic RoE updates without restart

### Risks & Mitigations
| Risk | Mitigation |
|------|------------|
| Guardrail blocks legitimate test | Operator can adjust RoE file; non-disableable by design |
| RoE file missing | Fail-closed; no RoE = no operations |

## Related Docs
- Generated code map: `docs/code/modules/hard_guardrail.md`
- RoE: `docs/code/modules/roe.md`
- Operation control: `docs/code/modules/operation_control.md`
