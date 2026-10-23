# Feasibility & Plan: `modules/framework_config.py`

## Overview

Central, environment-aware configuration for all Athena modules. Reads values from environment variables / `.env` (priority: env var → `.env` → coded default). Defines `FrameworkConfig` and `QuickConfig` presets (stealth, balanced, aggressive, debug). No secrets live in code.

## Feasibility Analysis

### Technical Feasibility
- **Buildable:** Yes — stdlib only (os, dotenv, pathlib)
- **Dependencies:** `python-dotenv` (optional via `load_dotenv`)
- **Complexity:** Low — ~323 lines, 2 classes
- **Risk:** Low — well-isolated config layer

### Operational Feasibility
- **Deployable:** Yes — `.env.example` template provided; `.env` is gitignored
- **Performance:** Negligible — loaded once at import
- **Reliability:** Graceful defaults when `.env` missing

### Security Feasibility
- **Safe-mode compliant:** Yes — `AETHELRED_SAFE_MODE` default `true`
- **Data handling:** API keys read from env/.env only; never written to disk by this module

## Plan

### Current State
- All tunables via env vars with sensible defaults
- Four operational profiles (stealth/balanced/aggressive/debug)
- `.env` not committed; `.env.example` is the placeholder

### Short-term (next session)
- Add validation for required keys when aggressive features enabled
- Centralize NVD API key + rate gate settings (shared with `cve_mapper.py`)

### Long-term
- Config schema validation (JSON Schema) at startup
- Hot-reload of config without restart

### Risks & Mitigations
| Risk | Mitigation |
|------|------------|
| Real keys accidentally committed | `.env` in `.gitignore`; CI secret scanning |
| Missing env vars in production | Sane defaults for all optional settings |

## Related Docs
- Generated code map: `docs/code/modules/framework_config.md`
- README: `README.md` §Configuration
