<!-- GENERATED FILE - DO NOT EDIT BY HAND.
     Regenerate: python scripts/gen_module_docs.py
     Verify:     python scripts/gen_module_docs.py --check -->

# `modules/framework_config.py`

> Aethelred Framework Configuration Central, environment-aware configuration for all modules All values can be overridden via a `.env` file or real environment variables

| Stat | Value |
|---|---|
| Source | `modules/framework_config.py` |
| Lines | 323 (210 non-blank) |
| SHA-256 | `f424a9373944f62a1db640267a0ddc56579121b02b3ce76c514c3f71a4c30d2f` |
| Classes | 2 |
| Module functions | 2 |
| Public methods | 8 |

## Classes

### `FrameworkConfig` (line 26)

Central configuration for the Aethelred framework All class attributes are derived from environment variables so that different deployment environments (dev, staging, production) can be configured without touching ...

| Method | Signature | Summary |
|---|---|---|
| `get_exploitation_config` | `def get_exploitation_config(cls) -> Dict[str, Any]` | Return a dict consumed by :class:`ExploitationModule` |
| `get_stealth_config` | `def get_stealth_config(cls) -> Dict[str, Any]` | Return a dict consumed by the stealth engine |
| `get_logging_config` | `def get_logging_config(cls) -> Dict[str, Any]` | Return a dict describing the logging subsystem configuration |
| `get_api_config` | `def get_api_config(cls) -> Dict[str, Any]` | Return public-safe API configuration (no secrets) |

### `QuickConfigs` (line 183)

Preset operational profiles that mutate :class:`FrameworkConfig` in-place

| Method | Signature | Summary |
|---|---|---|
| `stealth_profile` | `def stealth_profile() -> None` | Maximum stealth – evasive, randomized delays, moderate concurrency |
| `balanced_profile` | `def balanced_profile() -> None` | Balanced – moderate speed with reasonable stealth |
| `aggressive_profile` | `def aggressive_profile() -> None` | Aggressive – fast, comprehensive, likely to trigger IDS/WAF alerts |
| `debug_profile` | `def debug_profile() -> None` | Debug – maximum verbosity for troubleshooting and development |

## Module functions

| Function | Signature | Summary |
|---|---|---|
| `load_config` | `def load_config(profile: str='') -> None` | Apply a named preset profile If *profile* is empty the value of the ``AETHELRED_PROFILE`` environment variable is used, defaulting to ``'balanced'`` |
| `get_config` | `def get_config() -> Dict[str, Any]` | Return the full runtime configuration as a serialisable dictionary |
