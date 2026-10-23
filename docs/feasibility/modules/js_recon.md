# Feasibility & Plan: `modules/js_recon.py`

## Overview

JS recon: fetches JS, extracts endpoints/secrets/sinks. Severity downgrades built-in: sink needs user-controlled source within 400 chars else low/info. Never raises. ~117 lines, 0 classes.

## Feasibility Analysis

### Technical Feasibility
- **Buildable:** Yes — aiohttp + regex
- **Dependencies:** `aiohttp`
- **Complexity:** Low — JS fetching + pattern extraction
- **Risk:** Low — passive JS analysis; no execution

### Operational Feasibility
- **Deployable:** Yes — part of discovery/recon phase
- **Performance:** JS file fetch + regex scan; bounded
- **Reliability:** Never raises; graceful on non-JS responses

### Security Feasibility
- **Safe-mode compliant:** Yes — passive JS analysis; no execution
- **Severity downgrade:** Sink needs user-controlled source within 400 chars else low/info (reduces false positives)

## Plan

### Current State
- Fetches JS; extracts endpoints/secrets/sinks
- Severity downgrades: sink without nearby user-controlled source = low/info
- Never raises

### Short-term (next session)
- Add additional secret patterns (API keys, tokens, AWS keys)
- Integrate with hidden_asset_scanner for exposed JS endpoints

### Long-term
- JS library version detection (vulnerable library checks)
- DOM-based XSS candidate identification

### Risks & Mitigations
| Risk | Mitigation |
|------|------------|
| False secret positives | Severity downgrade; user-controlled source proximity check |
| Large JS files | Bounded scan; size limits |

## Related Docs
- Generated code map: `docs/code/modules/js_recon.md`
