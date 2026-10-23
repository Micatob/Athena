# Feasibility & Plan: `modules/plugin_system.py`

## Overview

Plugin system: `BasePlugin` ABC + `PluginLoader` auto-discovers subclasses in `plugins/`. Shipped plugins: `dns_enum`, `wordpress_scanner`. ~63 lines, 2 classes.

## Feasibility Analysis

### Technical Feasibility
- **Buildable:** Yes — importlib, abc
- **Dependencies:** None external
- **Complexity:** Low — ABC + auto-discovery
- **Risk:** Low — plugins are optional extensions

### Operational Feasibility
- **Deployable:** Yes — `python athena.py --list-plugins`; `loader.run_plugin(name, target)`
- **Performance:** Negligible — plugin discovery at startup
- **Reliability:** Plugin failures isolated; don't affect core scan

### Security Feasibility
- **Safe-mode compliant:** Yes — plugins run within safe-mode bounds
- **Authorization:** Plugin operations subject to engagement gate

## Plan

### Current State
- `BasePlugin` ABC with `run()` interface
- `PluginLoader` auto-discovers in `plugins/`
- Shipped: `dns_enum`, `wordpress_scanner`

### Short-term (next session)
- Add plugin capability declarations (safe_mode, requires_auth)
- Plugin configuration via `.env`

### Long-term
- Plugin marketplace / registry
- Third-party plugin signing

### Risks & Mitigations
| Risk | Mitigation |
|------|------------|
| Plugin crashes scan | Failures isolated; core scan continues |
| Malicious plugin | Plugins run in same process; audit plugin sources |

## Related Docs
- Generated code map: `docs/code/modules/plugin_system.md`
- Plugins: `docs/code/plugins/dns_enum.md`, `docs/code/plugins/wordpress_scanner.md`
- README: `README.md` §Plugins
