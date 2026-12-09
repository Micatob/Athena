<!-- GENERATED FILE - DO NOT EDIT BY HAND.
     Regenerate: python scripts/gen_module_docs.py
     Verify:     python scripts/gen_module_docs.py --check -->

# `modules/source_recon.py`

> Source-aware route and sink harvesting (optional white-box assist).

| Stat | Value |
|---|---|
| Source | `modules/source_recon.py` |
| Lines | 391 (332 non-blank) |
| SHA-256 | `4a468fd5e64b71ff141a6f5af684b752cf5d22c370bc7cb35a3241b4348015d4` |
| Classes | 1 |
| Module functions | 1 |
| Public methods | 0 |

## Classes

### `SourceReconConfig` (line 115)

## Module functions

| Function | Signature | Summary |
|---|---|---|
| `harvest_source` | `def harvest_source(repo_path: str, base_urls: Sequence[str], config: Optional[SourceReconConfig]=None) -> Dict[str, Any]` | Harvest same-origin route candidates and sink locations. |
