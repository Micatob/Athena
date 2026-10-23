# Feasibility & Plan: `scripts/gen_module_docs.py`

## Overview

Deterministic per-file code documentation generator. Produces one markdown file per Python source file under `docs/code/`, mirroring source tree. AST-only extraction (never imports Athena code). `--check` mode for CI drift detection. ~472 lines, 0 classes.

## Feasibility Analysis

### Technical Feasibility
- **Buildable:** Yes — stdlib (ast, hashlib, pathlib, argparse)
- **Dependencies:** None external
- **Complexity:** Low — AST parsing + markdown rendering
- **Risk:** Low — docs generation is independent of runtime

### Operational Feasibility
- **Deployable:** Yes — `python scripts/gen_module_docs.py` (write) / `--check` (verify)
- **Performance:** Fast — parses all source files in seconds
- **Reliability:** SyntaxError on unparseable source returns exit 2

### Security Feasibility
- **Safe-mode compliant:** Yes — docs generation only; no target interaction
- **Data handling:** Source file metadata only (SHA-256, line counts)

## Plan

### Current State
- Source discovery: `athena.py`, `modules/`, `plugins/`, `scripts/`, `tests/`
- Doc rendering: module summary, stats table, imports, classes, methods, functions
- Index: `docs/code/README.md` with links to all generated docs
- `--check` mode: fails (exit 1) when committed docs don't match source
- `tests/test_module_docs.py`: local twin of CI `--check` gate

### Short-term (next session)
- Add feasibility/plan sections to generated docs (this workstream)
- CI integration: `gen_module_docs.py --check` in lint job

### Long-term
- Doc template customization per module type
- Cross-reference links between related modules

### Risks & Mitigations
| Risk | Mitigation |
|------|------------|
| Docs drift from source | `--check` gate in CI fails on drift |
| Source parse errors | `--check` returns exit 2; operator notified |

## Related Docs
- Generated code map: `docs/code/scripts/gen_module_docs.md`
- Tests: `docs/code/tests/test_module_docs.md`
- All generated docs: `docs/code/`
