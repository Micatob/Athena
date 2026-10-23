# Feasibility & Plan: `modules/supply_chain_recon.py`

## Overview

Supply-chain recon (Athena native, offline). Harvests npm package set from JS text (no new fetches), builds SBOM, verdicts against local OSV cache if present. Passive + offline. Never raises. ~68 lines, 0 classes.

## Feasibility Analysis

### Technical Feasibility
- **Buildable:** Yes — stdlib + regex
- **Dependencies:** None external; optional local OSV cache
- **Complexity:** Low — JS text parsing + SBOM generation
- **Risk:** Low — passive; offline; no network

### Operational Feasibility
- **Deployable:** Yes — part of discovery/recon phase
- **Performance:** JS text scan; no fetches
- **Reliability:** Never raises; local OSV cache optional

### Security Feasibility
- **Safe-mode compliant:** Yes — passive supply-chain analysis
- **Data handling:** JS package names only; no target data

## Plan

### Current State
- npm package set harvested from JS text (no new fetches)
- SBOM built from harvested packages
- Verdicts against local OSV cache (if present)
- Offline-safe; never raises

### Short-term (next session)
- Add additional package ecosystems (PyPI, Maven, Go)
- Integrate OSV API (optional, with rate limits)

### Long-term
- Supply-chain vulnerability alerting
- SBOM export (SPDX/CycloneDX)

### Risks & Mitigations
| Risk | Mitigation |
|------|------------|
| Missing package in harvest | JS text parsing is best-effort; not exhaustive |
| OSV cache stale | Local cache optional; scan continues without it |

## Related Docs
- Generated code map: `docs/code/modules/supply_chain_recon.md`
