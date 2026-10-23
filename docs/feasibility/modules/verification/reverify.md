# Feasibility & Plan: `modules/verification/reverify.py`

## Overview

Evidence-based re-verification: turns scanner detection into proven finding. Three proof recipes cheapest first: L1 self-evident (`observation`), L1 re-check (`header_absence`/`marker_present`/`exposed_content`/`allowed_method`/`origin_reflection`/`open_redirect`), L2 differential (`expression_evaluation`/`boolean_differential`/`vhost_differential`). All READ-ONLY. ~1078 lines, 3 classes.

## Feasibility Analysis

### Technical Feasibility
- **Buildable:** Yes — aiohttp, ast-safe eval
- **Dependencies:** `aiohttp` for HTTP re-fetches
- **Complexity:** High — recipe dispatch, marker/preset management, circuit breaker
- **Risk:** Low — read-only; no payload execution; inconclusive is honest

### Operational Feasibility
- **Deployable:** Yes — wired into `athena.py` pipeline after detection
- **Performance:** 1-3 requests per finding; circuit breaker after 3 consecutive errors
- **Reliability:** Live re-check outranks stale detection markers; network errors = `verification.error`

### Security Feasibility
- **Safe-mode compliant:** Yes — GET/OPTIONS re-requests; payloads only replayed exactly as scanner already sent
- **No guessing:** No recipe + no handler → inconclusive ("a lead is never promoted to proof by guessing")

## Plan

### Current State
- `ReVerifier` with `recipe_for()` dispatch
- `TYPE_MARKER_PRESETS`, `KNOWN_HEADERS`, `HEADER_ALIASES`, `OBSERVATION_KEYS`, `DIRECTORY_LISTING_MARKERS`, `CONTENT_SIGNALS`
- `_safe_eval` uses whitelist `ast` walk (not eval of user strings)
- Circuit breaker: 3 consecutive connection errors
- `proof_kind` (`response_signature` \| `timing` \| `oob` \| `none`) + `confidence`

### Short-term (next session)
- Live scan: look for `Proof: ...` lines instead of `proven: 0`
- Verify `--no-verify` skips re-probes

### Long-term
- Additional recipes (boolean differential, vhost differential)
- Verification result caching

### Risks & Mitigations
| Risk | Mitigation |
|------|------------|
| Host goes dark mid-scan | Circuit breaker prevents `timeout x findings` burn |
| Re-check disproves detection | Live result outranks stale markers; finding stays as lead |

## Related Docs
- Generated code map: `docs/code/modules/verification/reverify.md`
- Tests: `docs/code/tests/test_verification_edge.md`
- Prompt A: `PROMPT_A_RESILIENCE.md` §Verification status model
