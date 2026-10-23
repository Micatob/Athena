# Feasibility & Plan: `tests/test_correlation.py`

## Overview

Prompt A criterion 4: native + nuclei correlation units. 5 tests. ~107 lines, 1 class.

## Feasibility Analysis

### Technical Feasibility
- **Buildable:** Yes — pytest
- **Dependencies:** `modules.correlation`
- **Complexity:** Low — deterministic grouping tests
- **Risk:** Low — deterministic; no LLM

### Operational Feasibility
- **Deployable:** Yes — `pytest tests/test_correlation.py -q`
- **Performance:** Fast — unit tests on grouping logic
- **Reliability:** Deterministic grouping; same input → same output

### Security Feasibility
- **Safe-mode compliant:** Yes — tests only
- **Data handling:** Synthetic findings; no real data

## Plan

### Current State
- 5 tests: native + nuclei finding on same path/param → merged, `corroborated: true`, summary counts updated
- Leftovers labelled `tool_only: True`

### Short-term (next session)
- Add causal relationship test (A enables B)
- Add impact aggregation test across correlated findings

### Long-term
- Cross-tool correlation with additional engines (sqlmap, dalfox)
- Correlation visualization test

### Risks & Mitigations
| Risk | Mitigation |
|------|------------|
| Over-merging | Group key includes path + vuln class + param; deterministic |
| Missing nuclei mapping | Unmatched findings kept as `tool_only` (never dropped) |

## Related Docs
- Generated code map: `docs/code/tests/test_correlation.md`
- Correlation: `docs/code/modules/correlation.md`
- Prompt A: `PROMPT_A_RESILIENCE.md` §Cross-tool finding correlation
