<!-- GENERATED FILE - DO NOT EDIT BY HAND.
     Regenerate: python scripts/gen_module_docs.py
     Verify:     python scripts/gen_module_docs.py --check -->

# `modules/recon_orchestrator.py`

> Athena - Recon Orchestrator (Athena native fan-out/fan-in) Runs independent recon tools concurrently, converges, merges into graph_lite. Every tool: timeout + never-raise + structured status. Missing dep = skip line.

| Stat | Value |
|---|---|
| Source | `modules/recon_orchestrator.py` |
| Lines | 122 (108 non-blank) |
| SHA-256 | `a3110df7b44a250eb42a4e731b8569f1636a3affec4c2a0c5b3838c077f4bdd9` |
| Classes | 0 |
| Module functions | 1 |
| Public methods | 0 |

## Module functions

| Function | Signature | Summary |
|---|---|---|
| `omega_recon` | `async def omega_recon(target: str, discovery_results: Dict[str, Any]=None, enabled: List[str]=None, wordlist: List[str]=None) -> Dict[str, Any]` | Run the Athena recon pack. Returns {tools, findings, graph_stats, duration_s}. |
