# Feasibility & Plan: `modules/operations_guide.py`

## Overview

PTES methodology guide (`--guide` / `--guide --export out.json`). Pre-engagement through reporting methodology. ~634 lines, 0 classes.

## Feasibility Analysis

### Technical Feasibility
- **Buildable:** Yes — stdlib + json export
- **Dependencies:** None external
- **Complexity:** Low — documentation content
- **Risk:** Low — reference material only

### Operational Feasibility
- **Deployable:** Yes — `python athena.py --guide` shows interactive guide
- **Performance:** Negligible
- **Reliability:** Static content; no runtime dependencies

### Security Feasibility
- **Safe-mode compliant:** Yes — reference documentation
- **Data handling:** No data processing

## Plan

### Current State
- PTES methodology guide (pre-engagement → reporting)
- `--guide` interactive; `--guide --export guide.json` JSON export

### Short-term (next session)
- Verify guide content matches current pipeline stages
- Add Prompt A/B/C phase documentation

### Long-term
- Guide versioning aligned with Athena releases
- Interactive guided assessment wizard

### Risks & Mitigations
| Risk | Mitigation |
|------|------------|
| Guide drifts from implementation | Review guide at each release; update `--guide` content |

## Related Docs
- Generated code map: `docs/code/modules/operations_guide.md`
- README: `README.md` §Operational guide
