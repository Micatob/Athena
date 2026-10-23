# Feasibility & Plan: `modules/reporting.py`

## Overview

Report generation: HTML/JSON/CSV/PDF/SARIF. Consolidated FIX_KB (~60 classes) with `resolve_fix(vtype)` for one consolidated fix per vulnerability class. Compliance summaries rewritten for pentester readability. ~3251 lines, 1 class.

## Feasibility Analysis

### Technical Feasibility
- **Buildable:** Yes — stdlib + ReportLab/WeasyPrint for PDF
- **Dependencies:** `reportlab`/`weasyprint` (optional for PDF)
- **Complexity:** High — many output formats, SARIF 2.1.0, compliance cards, remediation KB
- **Risk:** Medium — None in findings list previously crashed report; now hardened at all aggregation boundaries

### Operational Feasibility
- **Deployable:** Yes — `-o html\|json\|csv\|pdf\|sarif\|all`; `--export <path>`
- **Performance:** Report generation is fast; SARIF export included
- **Reliability:** Non-dict findings dropped + debug log; never raises on malformed data

### Security Feasibility
- **Safe-mode compliant:** Yes — reporting is read-only
- **Data handling:** `mask_paths()`/`mask_paths_deep()` collapse `C:\Users\<name>` to `~` at all export choke points (HTML/JSON/CSV/SARIF/XML/PDF)

## Plan

### Current State
- `FIX_KB` (~60 classes) + `resolve_fix(vtype)`: ordered substring match (specific first)
- `generate_recommendations()`: one entry per class, severity/timeline from findings (worst wins)
- `_generate_compliance_summary()`: pentester-readable cards (`standard`, `scope`, `what_this_means`, `next_steps`)
- `build_sarif()`: SARIF 2.1.0 with stable `athena/<slug>` rule ids; excludes false-positive findings
- `format_compliance_html()`: rendered cards replacing raw JSON dump

### Short-term (next session)
- Fix remaining f-string SyntaxErrors (E999) on Python 3.11 (3 disclosure "Reproduce" lines)
- Verify SARIF output rules/levels correct

### Long-term
- Interactive HTML report with drill-down
- Custom report templates

### Risks & Mitigations
| Risk | Mitigation |
|------|------------|
| None in findings crashes report | None-hardening: drop non-dicts + debug log, never raise |
| Placeholder fix text | FIX_KB concrete fixes; placeholder text removed |

## Related Docs
- Generated code map: `docs/code/modules/reporting.md`
- Remediation KB tests: `docs/code/tests/test_remediation_kb.md`
