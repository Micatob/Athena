# Feasibility & Plan: `modules/correlation.py`

## Overview

Cross-tool finding correlation (native scanner + external engines). Deterministic grouping by (normalized path + vuln class + param). Merged findings get `sources` + `corroborated: True`; unmatched nuclei-only findings labelled `tool_only`. Summary feeds `corroborated_findings` / `tool_only_findings`. ~282 lines, 1 class.

## Feasibility Analysis

### Technical Feasibility
- **Buildable:** Yes — stdlib; no LLM required
- **Dependencies:** None external (reuses normalize helpers from `ai_integration.py`)
- **Complexity:** Low — deterministic grouping logic
- **Risk:** Low — no hallucination risk; deterministic

### Operational Feasibility
- **Deployable:** Yes — runs after nuclei + native scan; before AI triage
- **Performance:** Linear in number of findings
- **Reliability:** Deterministic; same input always produces same output

### Security Feasibility
- **Safe-mode compliant:** Yes — correlation is read-only analysis
- **Data handling:** No data sent externally; local grouping only

## Plan

### Current State
- Group by (normalized path + vuln class + param)
- Merged: `sources: ['athena-native', 'nuclei:<template>']`, `corroborated: True`
- Leftovers: `tool_only: True`
- `summary()` feeds `corroborated_findings` / `tool_only_findings`

### Short-term (next session)
- Add correlation to report executive summary
- Test: native + nuclei on same path/param → merged, `corroborated: true`

### Long-term
- Causal relationship detection (A enables B)
- Impact aggregation across correlated findings

### Risks & Mitigations
| Risk | Mitigation |
|------|------------|
| Over-merging unrelated findings | Group key includes param + vuln class; deterministic |
| Missing nuclei-template mapping | Unmatched findings kept as `tool_only` (never dropped) |

## Related Docs
- Generated code map: `docs/code/modules/correlation.md`
- Tests: `docs/code/tests/test_correlation.md`
- Prompt A: `PROMPT_A_RESILIENCE.md` §Cross-tool finding correlation
