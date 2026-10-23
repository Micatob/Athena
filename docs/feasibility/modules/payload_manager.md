# Feasibility & Plan: `modules/payload_manager.py`

## Overview

Payload Manager: centralised, profile-aware payload registry. Merges built-in payloads from `config/payloads.json` with user-supplied custom payloads at runtime. WAF-bypass techniques and payload templates. ~675 lines, 1 class.

## Feasibility Analysis

### Technical Feasibility
- **Buildable:** Yes — stdlib + json
- **Dependencies:** `config/payloads.json` (ships with repo)
- **Complexity:** Low — registry pattern with merge logic
- **Risk:** Low — pure data management

### Operational Feasibility
- **Deployable:** Yes — used by scanner and exploitation modules
- **Performance:** Negligible — in-memory payload registry
- **Reliability:** Missing payload file falls back to built-in list

### Security Feasibility
- **Safe-mode compliant:** Yes — payload data only; no execution
- **Data handling:** Payloads are templates; not executed by this module

## Plan

### Current State
- `payload_manager.register_payload(type, payload, metadata)`
- `payload_manager.load_custom_payloads(path)`
- `payload_manager.export_effective_payloads()` for audit
- Merges built-in (`config/payloads.json`) + custom runtime payloads

### Short-term (next session)
- Profile-aware payload selection (stealth vs aggressive)
- Payload effectiveness tracking

### Long-term
- Payload signing/verification for supply-chain integrity
- Community payload sharing

### Risks & Mitigations
| Risk | Mitigation |
|------|------------|
| Malicious custom payloads | Payloads are templates; executed only by caller with scope gate |
| Payload file missing | Falls back to built-in list |

## Related Docs
- Generated code map: `docs/code/modules/payload_manager.md`
- Tests: `docs/code/tests/test_logging.md` (payload manager tests)
- README: `README.md` §Custom Payloads
