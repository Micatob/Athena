# Feasibility & Plan: `tests/test_module_docs.py`

## Overview

Generated code-map documentation drift gate: tests that `docs/code/` always matches source. Local twin of CI `--check` gate. ~104 lines, 0 classes.

## Feasibility Analysis

### Technical Feasibility
- **Buildable:** Yes — pytest + `scripts.gen_module_docs` import
- **Dependencies:** `scripts.gen_module_docs` (stdlib only)
- **Complexity:** Low — property-based tests on doc generation
- **Risk:** Low — docs verification only

### Operational Feasibility
- **Deployable:** Yes — `pytest tests/test_module_docs.py` runs drift check
- **Performance:** Fast — builds all docs in memory and compares
- **Reliability:** Deterministic ordering; same source → byte-identical docs

### Security Feasibility
- **Safe-mode compliant:** Yes — test only
- **Data handling:** Source file metadata only

## Plan

### Current State
- `test_source_discovery_finds_the_real_tree` — verifies source tree discovery
- `test_every_source_file_has_a_generated_doc` — no missing docs
- `test_generated_docs_match_the_source_exactly` — drift gate
- `test_no_orphaned_docs` — deleted source → no ghost doc
- `test_index_links_every_source_file` — index completeness
- `test_check_mode_reports_clean` — `--check` returns 0
- Signature + summary unit tests for `gen_module_docs` helpers

### Short-term (next session)
- Add feasibility/plan doc drift check (when feasibility docs are auto-generated)
- CI integration for feasibility docs

### Long-term
- Feasibility docs auto-generated from source annotations

### Risks & Mitigations
| Risk | Mitigation |
|------|------------|
| New source file without doc | Test fails before CI; operator runs generator |
| Doc drift | `--check` gate catches it |

## Related Docs
- Generated code map: `docs/code/tests/test_module_docs.md`
- Generator: `docs/code/scripts/gen_module_docs.md`
