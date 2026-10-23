<!-- GENERATED FILE - DO NOT EDIT BY HAND.
     Regenerate: python scripts/gen_module_docs.py
     Verify:     python scripts/gen_module_docs.py --check -->

# `modules/kev.py`

> modules.kev.py — CISA Known Exploited Vulnerabilities (KEV) enrichment The KEV catalog is the authoritative list of CVEs exploited in the wild Athena cross-references every mapped CVE against it so the report can say ...

| Stat | Value |
|---|---|
| Source | `modules/kev.py` |
| Lines | 203 (160 non-blank) |
| SHA-256 | `9e2b7ac1fc1278cb20806fcafc9580ae016da5d04bef47be49031506df034fe6` |
| Classes | 0 |
| Module functions | 6 |
| Public methods | 0 |

## Module functions

| Function | Signature | Summary |
|---|---|---|
| `fetch_kev_feed` | `def fetch_kev_feed(url: str=KEV_URL, timeout: int=15) -> Optional[Dict[str, Any]]` | Download the KEV JSON feed. Returns None on any failure |
| `load_kev_catalog` | `def load_kev_catalog(cache_path: Optional[str]=None, max_age: float=CACHE_TTL_SECONDS, refresh: bool=True, url: str=KEV_URL) -> Dict[str, Dict[str, Any]]` | Load the KEV catalog (cached, optionally refreshed). Never raises |
| `is_kev` | `def is_kev(cve_id: str, catalog: Dict[str, Dict[str, Any]]) -> bool` | Exact (case-insensitive) KEV membership test |
| `kev_entry` | `def kev_entry(cve_id: str, catalog: Dict[str, Dict[str, Any]]) -> Optional[Dict[str, Any]]` | Return the KEV entry for ``cve_id`` or None |
| `annotate_cve_results` | `def annotate_cve_results(version_results: List[Any], catalog: Dict[str, Dict[str, Any]]) -> Dict[str, Any]` | Flag KEV-listed CVEs in-place on ``VersionCVEResult`` objects Sets ``kev=True`` plus ``kev_due_date``/``kev_name`` on matching ``CVEResult`` items (attributes are created dynamically so older pickles/constructors keep ... |
| `cve_dict_kev_fields` | `def cve_dict_kev_fields(cve: Any) -> Dict[str, Any]` | Extract KEV annotation fields for report serialization |
