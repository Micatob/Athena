<!-- GENERATED FILE - DO NOT EDIT BY HAND.
     Regenerate: python scripts/gen_module_docs.py
     Verify:     python scripts/gen_module_docs.py --check -->

# `modules/origin_discovery.py`

> Athena - Origin discovery (CDN/WAF unmasking, fail-closed) Passive pivots (SPF/MX/SAN/favicon) + direct-fetch confirm. 60% HTML + 25% cert + 15% headers scoring. Never raises, SSRF-guarded.

| Stat | Value |
|---|---|
| Source | `modules/origin_discovery.py` |
| Lines | 107 (90 non-blank) |
| SHA-256 | `38f5619727bde86dfa7709ea4b07701989fdeaee7294f58b3500af1706e98cbf` |
| Classes | 0 |
| Module functions | 1 |
| Public methods | 0 |

## Module functions

| Function | Signature | Summary |
|---|---|---|
| `origin_discover` | `async def origin_discover(target: str, apex_scoped: bool=True) -> Dict[str, Any]` |  |
