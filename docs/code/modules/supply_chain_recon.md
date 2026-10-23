<!-- GENERATED FILE - DO NOT EDIT BY HAND.
     Regenerate: python scripts/gen_module_docs.py
     Verify:     python scripts/gen_module_docs.py --check -->

# `modules/supply_chain_recon.py`

> Athena - Supply-chain recon (Athena native, offline) Harvests npm package set from JS text (no new fetches), builds SBOM, verdicts against local OSV cache if present. Passive + offline. Never raises.

| Stat | Value |
|---|---|
| Source | `modules/supply_chain_recon.py` |
| Lines | 68 (58 non-blank) |
| SHA-256 | `846df10e5fe44314c0421ab6bb77d3717b8d8f3a369f20e08712d1a508ac9762` |
| Classes | 0 |
| Module functions | 2 |
| Public methods | 0 |

## Module functions

| Function | Signature | Summary |
|---|---|---|
| `harvest_packages` | `def harvest_packages(js_texts: List[str], technologies: List[str]=None) -> List[str]` |  |
| `verdict_packages` | `def verdict_packages(packages: List[str], osv_db: Dict[str, Any]=None) -> Dict[str, Any]` |  |
