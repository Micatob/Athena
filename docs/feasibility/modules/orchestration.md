# Feasibility & Plan: `modules/orchestration.py`

## Overview

Pipeline orchestrator implementing the 11-stage PTES-aligned pipeline: `engagement → recon → enumeration → discovery → scanning → validation → initial_access → post_exploitation_assessment → attack_path_analysis → impact_assessment → reporting`. Provides `StageState`, `StructuredError`, `PipelineOrchestrator`. ~509 lines, 5 classes.

## Feasibility Analysis

### Technical Feasibility
- **Buildable:** Yes — stdlib + asyncio
- **Dependencies:** None external
- **Complexity:** Medium — stage registry, artifact contracts, dependency gating
- **Risk:** Low — failure isolation; failed stages never abort the pipeline

### Operational Feasibility
- **Deployable:** Yes — stages runnable independently via `--stage <key>`
- **Performance:** Overhead minimal; stages run sequentially per pipeline
- **Reliability:** Structured error codes (`BLOCKED_BY_SCOPE`, `MISSING_DEPENDENCY`, `STAGE_TIMEOUT`); dependent stages gated, not crashed

### Security Feasibility
- **Safe-mode compliant:** Yes — orchestration is structural, no exploitation
- **Audit:** Every stage run emits `STAGE_RUN` audit event with authorization/scope decisions

## Plan

### Current State
- 11 stages defined; 4 module-backed (discovery, enumeration, scanning, reporting)
- 7 orchestration seams report `STAGE_NOT_IMPLEMENTED` (engagement, recon, validation, initial_access, post_exploitation_assessment, attack_path_analysis, impact_assessment)
- `StructuredError` codes are stable and serializable
- Artifact hand-off via `produces`/`requires` keys

### Short-term (next session)
- Implement module-backed stages for the 7 unimplemented seams
- `--preflight` explanations for each stage (WHAT/WHY/TARGET/IN SCOPE/EXPECTED EVIDENCE)

### Long-term
- Parallel stage execution where dependencies allow
- Dynamic stage graph based on target type

### Risks & Mitigations
| Risk | Mitigation |
|------|------------|
| Unimplemented seams confuse operators | Clear `STAGE_NOT_IMPLEMENTED` error; documented in README gaps |
| Stage dependency deadlocks | Acyclic stage order; `MISSING_DEPENDENCY` gating |

## Related Docs
- Generated code map: `docs/code/modules/orchestration.md`
- Pipeline docs: `README.md` §Pipeline orchestration
