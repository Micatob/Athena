# Feasibility & Plan: `tests/test_remediation_kb.py`

## Overview

Consolidated remediation + readable compliance tests (30 tests). No-placeholder-per-type (parametrised over all 10 live finding types), class-specific fix needles, consolidation, severity-from-finding, compliance readability + HTML not-a-JSON-dump, status semantics unchanged. ~370 lines, 8 classes.

## Feasibility Analysis

### Technical Feasibility
- **Buildable:** Yes — pytest
- **Dependencies:** `modules.reporting.FIX_KB`, `modules.athena`
- **Complexity:** Medium — fix KB validation + report rendering tests
- **Risk:** Low — tests validate remediation quality

### Operational Feasibility
- **Deployable:** Yes — `pytest tests/test_remediation_kb.py`
- **Performance:** Fast — unit tests on FIX_KB entries
- **Reliability:** Parametrised over all 10 live finding types

### Security Feasibility
- **Safe-mode compliant:** Yes — tests only
- **Data handling:** No real findings; synthetic test data

## Plan

### Current State
- 30 tests covering: no-placeholder-per-type, class-specific fixes, consolidation (10→7 entries), severity-from-finding, compliance readability, HTML not-JSON-dump
- KB quality gate: every FIX_KB entry splits into >=2 steps, no stubs, ends with verification step
- 5 entries completed: Authentication, Weak Password, Default Credentials, Session Fixation, JWT

### Short-term (next session)
- Complete remaining FIX_KB entries that failed quality bar
- Add compliance HTML rendering tests

### Long-term
- FIX_KB expansion to all finding types
- Automated fix verification (re-test after fix applied)

### Risks & Mitigations
| Risk | Mitigation |
|------|------------|
| Placeholder fix text | Quality gate tests catch stubs; 5 entries already completed |
| Conflicting severities | Consolidation by FIX_KB class; worst severity wins |

## Related Docs
- Generated code map: `docs/code/tests/test_remediation_kb.md`
- Reporting: `docs/code/modules/reporting.md`
- Session: `SESSION_STATE.md` (2026-10-22 remediation/compliance)
