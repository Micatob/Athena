# Feasibility & Plan: `modules/verification/oob.py`

## Overview

Out-of-band (OOB) callback verification. Pluggable collectors: interactsh (if binary on PATH), webhook.site (if `ATHENA_WEBHOOK_URL` env var), operator `--oob-domain` marker. Third-party gated behind `--allow-oob-third-party`. Polls collector up to `--oob-wait 60s`. Verdicts: `confirmed_oob` \| `inconclusive_oob` \| `skipped_no_collector`. ~550 lines, 7 classes.

## Feasibility Analysis

### Technical Feasibility
- **Buildable:** Yes — asyncio, HTTP polling
- **Dependencies:** Optional interactsh client; `aiohttp` for webhook polling
- **Complexity:** Medium — collector abstraction, polling loop, marker generation
- **Risk:** Low — OOB is advisory; inconclusive is honest outcome

### Operational Feasibility
- **Deployable:** Yes — `--oob-domain <domain>` + `--oob-wait 60`; `--allow-oob-third-party` for interactsh/webhook.site
- **Performance:** Waits up to `--oob-wait` seconds per finding; undelivered probes skip wait window
- **Reliability:** Undelivered probes skip the 60s wait window; no hanging

### Security Feasibility
- **Safe-mode compliant:** Yes — OOB probes are evidence requests, not destructive
- **Data security:** Never sends target data to third-party collectors without `--allow-oob-third-party`

## Plan

### Current State
- Collectors: interactsh, webhook.site, operator `--oob-domain`, local listener fallback
- Payload injection: SSTI template callbacks; SQLi `LOAD_FILE`/`xp_dtree` style (safe mode only, evidence requests)
- Poll collector for up to `--oob-wait 60` seconds
- Verdicts: `confirmed_oob` \| `inconclusive_oob` \| `skipped_no_collector`

### Short-term (next session)
- Unit test: fake collector callback received → `confirmed_oob`; no callback → `inconclusive_oob`
- Verify `--allow-oob-third-party` gate works

### Long-term
- Additional collectors (DNS-log services, custom webhook)
- OOB result correlation across findings

### Risks & Mitigations
| Risk | Mitigation |
|------|------------|
| Target data leaked to third parties | `--allow-oob-third-party` required; default local/domain only |
| OOB wait burns scan time | Undelivered probes skip wait window; `--oob-wait` configurable |

## Related Docs
- Generated code map: `docs/code/modules/verification/oob.md`
- Tests: `docs/code/tests/test_verification.md`
- Prompt A: `PROMPT_A_RESILIENCE.md` §Out-of-band confirmation
