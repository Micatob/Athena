# Feasibility & Plan: `modules/roe.py`

## Overview

RoE loader: thin wrapper over `hard_guardrail.RoE`. ~26 lines, 0 classes.

## Feasibility Analysis

### Technical Feasibility
- **Buildable:** Yes — stdlib + json
- **Dependencies:** `modules.hard_guardrail`
- **Complexity:** Low — thin wrapper/loader
- **Risk:** Low — loader only

### Operational Feasibility
- **Deployable:** Yes -- `--roe-file` loads RoE configuration
- **Performance:** Negligible — single file read
- **Reliability:** Missing RoE file = fail-closed

### Security Feasibility
- **Safe-mode compliant:** Yes — RoE loading is safety mechanism
- **Data handling:** RoE file contains target/exclusion/technique rules

## Plan

### Current State
- Thin wrapper over `hard_guardrail.RoE`
- Loads RoE JSON from `--roe-file`

### Short-term (next session)
- `--roe-file` CLI flag wiring in `athena.py`
- RoE validation schema

### Long-term
- RoE hot-reload
- Multiple RoE profiles per engagement

### Risks & Mitigations
| Risk | Mitigation |
|------|------------|
| Malformed RoE JSON | Fail-closed; validation error on load |
| Missing RoE file | No operations without RoE (fail-closed) |

## Related Docs
- Generated code map: `docs/code/modules/roe.md`
- Hard guardrail: `docs/code/modules/hard_guardrail.md`
