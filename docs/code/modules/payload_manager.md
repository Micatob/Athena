<!-- GENERATED FILE - DO NOT EDIT BY HAND.
     Regenerate: python scripts/gen_module_docs.py
     Verify:     python scripts/gen_module_docs.py --check -->

# `modules/payload_manager.py`

> Payload Manager – Athena Security Suite Provides a centralised, profile-aware payload registry that merges built-in payloads from ``config/payloads.json`` with user-supplied custom payloads at runtime

| Stat | Value |
|---|---|
| Source | `modules/payload_manager.py` |
| Lines | 675 (517 non-blank) |
| SHA-256 | `9365d84b8f69e66eda5de580f03e001615ad0c6d10ccd1aaea9d9f8c0febcea4` |
| Classes | 1 |
| Module functions | 0 |
| Public methods | 7 |

## Athena-internal imports

- `modules.framework_config`

## Classes

### `PayloadManager` (line 439)

Centralised payload registry with profile support and custom payload loading The manager merges three payload sources, in order of precedence: 1. Built-in payloads (``_BUILTIN_PAYLOADS`` above) 2. Payloads from ...

| Method | Signature | Summary |
|---|---|---|
| `get_payloads` | `def get_payloads(self, vuln_type: str, profile: str='default', include_aggressive: bool=False) -> List[Any]` | Return payloads for *vuln_type* under the given *profile* Args: vuln_type: Vulnerability category, e.g. ``'SQL_INJECTION'`` profile: Payload sub-category, e.g. ``'time_based'`` Falls back to ... |
| `get_all_profiles` | `def get_all_profiles(self, vuln_type: str) -> List[str]` | Return the list of available profile names for *vuln_type* |
| `list_categories` | `def list_categories(self) -> List[str]` | Return all registered vulnerability category names |
| `register_payload` | `def register_payload(self, vuln_type: str, payload: Any, profile: str='custom', metadata: Optional[Dict[str, Any]]=None) -> None` | Register a single payload into the custom layer at runtime Args: vuln_type: Vulnerability category payload: The payload value (string, tuple, etc.) profile: Profile / sub-category to place it under metadata: ... |
| `load_custom_payloads` | `def load_custom_payloads(self, path: str) -> int` | Load custom payloads from a JSON file and merge them into the custom layer Expected JSON format:: |
| `export_effective_payloads` | `def export_effective_payloads(self) -> Dict[str, Any]` | Return the complete merged payload registry for audit purposes The export separates built-in payloads from custom ones so that security auditors can distinguish the operator's additions |
| `get_waf_bypass` | `def get_waf_bypass(self, vuln_type: str) -> List[str]` | Return WAF bypass variants for the given vulnerability type Falls back to an empty list when no bypass techniques are defined for the requested category |
