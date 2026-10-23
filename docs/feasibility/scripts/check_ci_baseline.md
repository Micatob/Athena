# Feasibility & Plan: `scripts/check_ci_baseline.py`

## Overview

Baseline gate for CI: fail only on NEW lint/security findings. Snapshots known findings (digits masked, paths normalized); counts compared so extra copies are new. flake8 = any new finding blocks; bandit = new HIGH/UNDEFINED blocks, new medium/low warn. ~160 lines, 0 classes.

## Feasibility Analysis

### Technical Feasibility
- **Buildable:** Yes — stdlib + subprocess (flake8/bandit)
- **Dependencies:** `flake8`, `bandit` (CI-installed)
- **Complexity:** Low — finding capture + baseline comparison
- **Risk:** Low — CI gating only; doesn't affect scan

### Operational Feasibility
- **Deployable:** Yes — CI lint/security jobs capture findings (`|| true`) then gate via checker
- **Performance:** One flake8 + bandit run per CI job
- **Reliability:** Baselines committed (`.github/flake8-baseline.txt` 1172 entries; `.github/bandit-baseline.txt` 345)

### Security Feasibility
- **Safe-mode compliant:** Yes — CI security gate
- **Data handling:** Finding messages (digits masked); no secrets

## Plan

### Current State
- flake8 baseline: any new finding blocks CI
- bandit baseline: new HIGH/UNDEFINED blocks; new medium/low warns
- Baselines committed; paths normalized (`/`-separated) for cross-platform
- Both HIGH B324 md5 findings resolved (`usedforsecurity=False`)

### Short-term (next session)
- pip-audit fixed (`pip-audit -r requirements.txt`)
- Bandit pinned to 1.9.4 to match baseline

### Long-term
- Automated baseline update on intentional changes
- Security finding trend reporting

### Risks & Mitigations
| Risk | Mitigation |
|------|------------|
| Baseline drift hides new issues | Count comparison: extra copies are new findings |
| Baseline too permissive | HIGH/UNDEFINED always block; medium/low warn only |

## Related Docs
- Generated code map: `docs/code/scripts/check_ci_baseline.md`
- CI: `.github/workflows/ci.yml`
