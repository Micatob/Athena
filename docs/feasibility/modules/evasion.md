# Feasibility & Plan: `modules/evasion.py`

## Overview

EvasionEngine: proxies, Tor, jitter, UA rotation. ~181 lines, 4 classes.

## Feasibility Analysis

### Technical Feasibility
- **Buildable:** Yes — stdlib + aiohttp
- **Dependencies:** `aiohttp`; optional Tor (`socks5://127.0.0.1:9050`)
- **Complexity:** Low — header rotation, jitter, proxy routing
- **Risk:** Low — evasion is optional; scan works without it

### Operational Feasibility
- **Deployable:** Yes — `--proxy URL` or `--tor`; `--random-agent`; `--jitter N`
- **Performance:** Jitter adds deliberate delay; slower scans
- **Reliability:** Proxy failures degrade to direct connection

### Security Feasibility
- **Safe-mode compliant:** Yes — evasion is stealth mechanism
- **Tor:** Expects `socks5://127.0.0.1:9050`; operator-controlled

## Plan

### Current State
- Stealth timing; random user agents; noise headers; proxy support; Tor routing
- `--proxy`, `--tor`, `--random-agent`, `--jitter` CLI flags

### Short-term (next session)
- Add user-agent pool rotation per profile
- Proxy health check before routing

### Long-term
- Domain fronting; meek-like transports
- Rotating residential proxies (operator-supplied)

### Risks & Mitigations
| Risk | Mitigation |
|------|------------|
| Evasion slows scan excessively | Profile-based: stealth = maximum delay; aggressive = minimal |
| Proxy failure breaks scan | Degrade to direct connection; one skip line |

## Related Docs
- Generated code map: `docs/code/modules/evasion.md`
- README: `README.md` §Scan engine options (§Evasion / routing)
