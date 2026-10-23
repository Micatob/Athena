# Feasibility & Plan: `modules/findings.py`

## Overview

Standardized finding lifecycle, evidence objects with integrity metadata, and conservative secret redaction. ~783 lines, 10 classes.

## Feasibility Analysis

### Technical Feasibility
- **Buildable:** Yes — stdlib
- **Dependencies:** None external
- **Complexity:** Low — data model classes
- **Risk:** Low — pure data structures

### Operational Feasibility
- **Deployable:** Yes — used throughout pipeline for finding representation
- **Performance:** Negligible — in-memory objects
- **Reliability:** Confirmation requires validated evidence; dedup keys stable

### Security Feasibility
- **Safe-mode compliant:** Yes — data model only
- **Data handling:** Secret redaction conservative; evidence integrity metadata

## Plan

### Current State
- Finding lifecycle transitions (valid → invalid)
- Confirmation requires validated evidence
- Dedup keys and registry persistence
- Evidence objects with integrity metadata
- Conservative secret redaction (Sk pattern `{24}`→`{4,}` relaxed for placeholder values)

### Short-term (next session)
- Add `proof_kind`/`verification_recipe` fields to finding records
- Backfill `curl` repro for disclosure findings with no payload

### Long-term
- Finding versioning/schema migration
- Digital signatures for evidence integrity

### Risks & Mitigations
| Risk | Mitigation |
|------|------------|
| Secret leakage in reports | Conservative redaction; `mask_paths()` at export |
| Stripe pattern false positives | Relaxed counts (`{4,}`); real 24+ char keys still detected |

## Related Docs
- Generated code map: `docs/code/modules/findings.md`
- Tests: `docs/code/tests/test_findings.md`
