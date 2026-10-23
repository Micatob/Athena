# Feasibility & Plan: `modules/serialized_scan.py`

## Overview

Serialized-object passive detection: detects insecure-deserialization sinks WITHOUT deserializing. Bomb-safe: base64-decode capped, recursion capped, never eval/pickle.loads. Writes info + ... ~88 lines, 0 classes.

## Feasibility Analysis

### Technical Feasibility
- **Buildable:** Yes — stdlib (base64, ast)
- **Dependencies:** None external
- **Complexity:** Low — pattern matching without deserialization
- **Risk:** Low — explicitly never deserializes; bomb-safe

### Operational Feasibility
- **Deployable:** Yes — part of vulnerability scanning (deserialization checks)
- **Performance:** Capped base64 decode + recursion limit
- **Reliability:** Never raises; info-level findings

### Security Feasibility
- **Safe-mode compliant:** Yes — never deserializes; no code execution
- **Data handling:** Scans object payloads; never executes

## Plan

### Current State
- Insecure-deserialization sink detection without deserialization
- Base64-decode capped; recursion capped; never eval/pickle.loads
- Info-level findings (not high severity — detection only)

### Short-term (next session)
- Add additional serialized format detectors (JSON, XML, YAML)
- Integrate with vulnerability_scanner deserialization checks

### Long-term
- Deserialization gadget chain analysis (read-only)
- Integration with exploit module for confirmed deserialization

### Risks & Mitigations
| Risk | Mitigation |
|------|------------|
| Accidental deserialization | Explicitly never calls eval/pickle.loads; bomb-safe |
| Base64 bomb | Decode capped; recursion limit |

## Related Docs
- Generated code map: `docs/code/modules/serialized_scan.md`
