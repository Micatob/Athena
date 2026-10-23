# Feasibility & Plan: `plugins/wordpress_scanner.py`

## Overview

WordPress fingerprinting plugin. ~76 lines, 1 class.

## Feasibility Analysis

### Technical Feasibility
- **Buildable:** Yes — aiohttp + regex
- **Dependencies:** `aiohttp`
- **Complexity:** Low — WordPress-specific fingerprint detection
- **Risk:** Low — passive WordPress detection

### Operational Feasibility
- **Deployable:** Yes — `loader.run_plugin('wordpress_scanner', target)`
- **Performance:** Few HTTP requests to WordPress-specific paths
- **Reliability:** Non-WordPress targets return negative; no crash

### Security Feasibility
- **Safe-mode compliant:** Yes — passive fingerprinting
- **Data handling:** WordPress paths/headers only

## Plan

### Current State
- WordPress fingerprinting plugin; auto-discovered by PluginLoader

### Short-term (next session)
- Add WordPress plugin/theme enumeration
- WordPress version vulnerability mapping

### Long-term
- WordPress-specific vulnerability checks (XML-RPC, REST API)
- WordPress exploit integration (safe-mode gated)

### Risks & Mitigations
| Risk | Mitigation |
|------|------------|
| False WordPress positives | Multiple fingerprint indicators required |
| WordPress site enumeration | Passive only; no content modification |

## Related Docs
- Generated code map: `docs/code/plugins/wordpress_scanner.md`
- Plugin system: `docs/code/modules/plugin_system.md`
