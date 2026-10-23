<!-- GENERATED FILE - DO NOT EDIT BY HAND.
     Regenerate: python scripts/gen_module_docs.py
     Verify:     python scripts/gen_module_docs.py --check -->

# `modules/cve_mapper.py`

> _(no module docstring - consider adding one)_

| Stat | Value |
|---|---|
| Source | `modules/cve_mapper.py` |
| Lines | 832 (702 non-blank) |
| SHA-256 | `3c9e541fc43d312b32bd9663499544c45c9d6053e4392048f370be5feb25d246` |
| Classes | 3 |
| Module functions | 8 |
| Public methods | 8 |

## Classes

### `CVEResult` (line 85)

| Method | Signature | Summary |
|---|---|---|
| `to_dict` | `def to_dict(self) -> Dict[str, Any]` |  |
| `from_dict` | `def from_dict(cls, data: Any) -> 'CVEResult'` |  |

### `VersionCVEResult` (line 133)

| Method | Signature | Summary |
|---|---|---|
| `to_dict` | `def to_dict(self) -> Dict[str, Any]` |  |
| `from_dict` | `def from_dict(cls, data: Any) -> 'VersionCVEResult'` |  |

### `CVEMapper` (line 403)

| Method | Signature | Summary |
|---|---|---|
| `query_nvd_api` | `async def query_nvd_api(self, keyword: str) -> Optional[List[CVEResult]]` | Keyword search against live NVD (kept for callers/back-compat) |
| `check_exploit_db` | `async def check_exploit_db(self, cve_id: str) -> Tuple[bool, Optional[str]]` |  |
| `map_versions` | `async def map_versions(self, technologies: List[Dict[str, Any]]) -> List[VersionCVEResult]` |  |
| `get_remediation` | `def get_remediation(self, cve: CVEResult, tech: str) -> str` |  |

## Module functions

| Function | Signature | Summary |
|---|---|---|
| `nvd_api_key` | `def nvd_api_key() -> str` | NVD API key from the environment ('' when unauthenticated) |
| `nvd_gap` | `def nvd_gap() -> float` | Seconds required between NVD requests: 5 req/30s anonymously (6.2s), 50 req/30s with ``NVD_API_KEY`` (0.6s) |
| `nvd_wait_seconds` | `def nvd_wait_seconds() -> float` | How long to block before the next request stays inside the budget |
| `nvd_stamp` | `def nvd_stamp() -> None` | Record that a request was just issued (success or failure) |
| `nvd_fetch_sync` | `def nvd_fetch_sync(params: Dict[str, Any], timeout: int=20) -> Optional[Dict[str, Any]]` | One rate-limited, API-key-aware, connection-closing NVD request Synchronous counterpart to :meth:`CVEMapper._nvd_get` that shares the same process-wide gate and API key, so report generation can never exceed one IP's ... |
| `cve_results_to_json` | `def cve_results_to_json(results: Any) -> List[Dict[str, Any]]` | Serialize CVE mapping results for checkpoints (objects or dicts) |
| `cve_results_from_json` | `def cve_results_from_json(data: Any) -> List[VersionCVEResult]` | Restore CVE mapping results saved by :func:`cve_results_to_json` |
| `split_name_version` | `def split_name_version(name: str, version: str='') -> Tuple[str, str]` | Return ``(product, version)`` from a technology entry Tech lists often carry the version inline ('PHP 8.0.30') with no separate ``version`` key — that mismatch silently disabled every lookup before (0 CVEs reported even ... |
