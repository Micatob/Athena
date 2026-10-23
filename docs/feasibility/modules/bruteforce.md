# Feasibility & Plan: `modules/bruteforce.py`

## Overview

Login-form bruteforcing and default-credential checks against FTP, SSH, MySQL, PostgreSQL, MSSQL, Redis, Telnet. `slow_spray`: sequential 4-9s gaps, 30 attempts, lockout abort (429/423/markers). ~466 lines, 1 class.

## Feasibility Analysis

### Technical Feasibility
- **Buildable:** Yes — socket + aiohttp for service bruteforce
- **Dependencies:** `aiohttp` for web form bruteforce
- **Complexity:** Medium — multiple service protocols; lockout detection
- **Risk:** High — bruteforce is destructive; account lockout risk

### Operational Feasibility
- **Deployable:** Yes — `python athena.py -m bruteforce`; `--unsafe` to disable safe mode
- **Performance:** `slow_spray` 4-9s gaps; 30 attempts max; lockout abort
- **Reliability:** Lockout abort on 429/423/markers; follow-up session re-verification

### Security Feasibility
- **Safe-mode compliant:** Yes — `SAFE_MODE` blocks destructive bruteforce
- **Authorization:** `--unsafe` required for aggressive credential testing

## Plan

### Current State
- Web login-form bruteforce; service default creds (FTP/SSH/MySQL/PostgreSQL/MSSQL/Redis/Telnet)
- `slow_spray` anti-lockout: sequential, 4-9s gaps, 30 attempts, lockout abort
- `FTPBruteforcer.check_anonymous()`: anonymous/blank/guest/anonymous@test.com/ftp@test.com
- Lockouts surface in console + HTML auth section (`spray_lockouts`)

### Short-term (next session)
- Bruteforce budgets: `FORM_DEADLINE_SECONDS`, `MAX_PARALLEL_ATTEMPTS`, `MAX_ATTEMPTS_PER_FORM`
- Reachability probe before bruteforce

### Long-term
- Credential stuffing (breach lists, operator-supplied)
- Multi-service credential reuse detection

### Risks & Mitigations
| Risk | Mitigation |
|------|------------|
| Account lockout | `slow_spray` lockout abort (429/423/markers); follow-up re-verification |
| Unauthorized bruteforce | Safe mode blocks; `--unsafe` + engagement required |

## Related Docs
- Generated code map: `docs/code/modules/bruteforce.md`
- Tests: `docs/code/tests/test_bruteforce_progress.md`
- README: `README.md` §Usage modes (§bruteforce)
