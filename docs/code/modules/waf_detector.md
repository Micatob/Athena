<!-- GENERATED FILE - DO NOT EDIT BY HAND.
     Regenerate: python scripts/gen_module_docs.py
     Verify:     python scripts/gen_module_docs.py --check -->

# `modules/waf_detector.py`

> Native WAF detection — runs FIRST, needs no binary wafw00f is still used when installed (richer fingerprint), but Athena must not depend on it: this module fingerprints the WAF from plain HTTP responses so the rest of ...

| Stat | Value |
|---|---|
| Source | `modules/waf_detector.py` |
| Lines | 262 (229 non-blank) |
| SHA-256 | `8bc0715358e84f29cd07050031faeb82c11ebae6aaf80e89002514b18b02221e` |
| Classes | 0 |
| Module functions | 2 |
| Public methods | 0 |

## Module functions

| Function | Signature | Summary |
|---|---|---|
| `detect_waf` | `async def detect_waf(target: str, session: Optional[aiohttp.ClientSession]=None) -> Dict[str, Any]` | Fingerprint the WAF in front of *target*. Never raises |
| `waf_notice` | `def waf_notice(result: Optional[Dict[str, Any]]) -> str` |  |
