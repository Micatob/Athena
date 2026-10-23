# Feasibility & Plan: `modules/cleanups_manager.py`

## Overview

Verified cleanup of temporary artifacts (`CleanupManager`). Tracks every temporary artifact Athena creates; removes afterwards with verification (removal only `verified` when follow-up check confirms artifact is gone). Zero-fill before deletion (`scrub=True`); failures isolated; audit-logged. ~194 lines, 3 classes.

## Feasibility Analysis

### Technical Feasibility
- **Buildable:** Yes — stdlib (os, pathlib, shutil)
- **Dependencies:** `modules.logging_config` (audit logger)
- **Complexity:** Low — registration/removal/verification lifecycle
- **Risk:** Low — cleanup failures isolated; one stuck artifact doesn't block others

### Operational Feasibility
- **Deployable:** Yes — used by pipeline for temporary artifacts
- **Performance:** Negligible; follow-up verification check is lightweight
- **Reliability:** `cleanup()` never raises; `verified` False if anything remains

### Security Feasibility
- **Safe-mode compliant:** Yes — cleanup is safety mechanism
- **Data handling:** `scrub=True` zero-fills before deletion for sensitive artifacts

## Plan

### Current State
- `register(path, scrub=True)`, `cleanup()` → report with `verified`/`remaining`
- Audit events: `ARTIFACT_CLEANUP`
- Zero-fill before deletion option

### Short-term (next session)
- Register all temp artifacts across pipeline stages
- Verify cleanup on scan interrupt (SIGINT)

### Long-term
- Artifact retention policies (keep findings logs, drop temp files)
- Remote artifact cleanup for distributed scans

### Risks & Mitigations
| Risk | Mitigation |
|------|------------|
| Stale temp files after crash | CleanupManager scans registry on startup |
| Sensitive data in temp files | `scrub=True` zero-fill before deletion |

## Related Docs
- Generated code map: `docs/code/modules/cleanup_manager.md`
- Tests: `docs/code/tests/test_cleanup_manager.md`
- README: `README.md` §Verified cleanup
