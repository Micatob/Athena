# Feasibility & Plan: `modules/finding_correlation.py`

## Overview

Cross-module finding deduplication, relationship detection, and impact aggregation. Groups findings by normalized keys (title, asset, module, type); detects related/duplicate/causal chains; aggregates severity. ~401 lines, 5 classes.

## Feasibility Analysis

### Technical Feasibility
- **Buildable:** Yes — stdlib
- **Dependencies:** None external
- **Complexity:** Medium — dedup keys, relationship detection, impact aggregation
- **Risk:** Low — deterministic; tested against all 10 live finding types

### Operational Feasibility
- **Deployable:** Yes — runs after scan; before report
- **Performance:** O(n²) worst case for relationship detection; fine for scan-scale finding sets
- **Reliability:** `_dedup_vulnerabilities` preserves dict objects; `verification` key flows into report

### Security Feasibility
- **Safe-mode compliant:** Yes — read-only analysis
- **Data handling:** No data modification; produces derived views only

## Plan

### Current State
- `deduplicate_findings(findings)` → unique + duplicates
- `detect_relationships(findings)` → related/duplicate/causal
- `aggregate_impact(findings)` → combined severity scores
- Filter by severity/asset/module/engagement

### Short-term (next session)
- Consolidate duplicate entries with conflicting severities (old dedup key was map key)
- Group by resolved FIX_KB class → one entry per class

### Long-term
- Causal chain visualization in report
- Cross-scan trend analysis

### Risks & Mitigations
| Risk | Mitigation |
|------|------------|
| Over-deduplication losing info | Preserve all originals; dedup is a view, not destructive |
| Relationship false positives | Causal chains require evidence, not heuristics |

## Related Docs
- Generated code map: `docs/code/modules/finding_correlation.md`
- Tests: `docs/code/tests/test_finding_correlation.md`
- README: `README.md` §Finding Correlation
