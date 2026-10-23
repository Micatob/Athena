<!-- GENERATED FILE - DO NOT EDIT BY HAND.
     Regenerate: python scripts/gen_module_docs.py
     Verify:     python scripts/gen_module_docs.py --check -->

# `modules/correlation.py`

> Cross-tool finding correlation (native scanner + external engines) Two scanners that agree on the same URL are stronger evidence than either alone; two scanners that never agree are a warning.  This module merges native ...

| Stat | Value |
|---|---|
| Source | `modules/correlation.py` |
| Lines | 282 (224 non-blank) |
| SHA-256 | `fa541cf85d80d897267eac3dfeaa36508e6a0f086042f9fb03bc95a9a5503d6c` |
| Classes | 1 |
| Module functions | 8 |
| Public methods | 1 |

## Classes

### `CorrelateResult` (line 175)

| Method | Signature | Summary |
|---|---|---|
| `summary` | `def summary(self) -> Dict[str, Any]` |  |

## Module functions

| Function | Signature | Summary |
|---|---|---|
| `normalize_class` | `def normalize_class(type_text: str='', template: str='') -> str` | Map a finding type / nuclei template id onto a vuln class key |
| `normalize_path` | `def normalize_path(url: str='') -> str` | ``scheme://host/path`` lowercased, no trailing slash, no query |
| `url_params` | `def url_params(url: str='') -> List[str]` | Query parameter names in ``url`` (decoded, order-preserved) |
| `extract_param` | `def extract_param(finding: Dict[str, Any]) -> Optional[str]` | Explicit parameter name, or None when the finding has none |
| `finding_template` | `def finding_template(finding: Dict[str, Any]) -> str` |  |
| `is_tool_finding` | `def is_tool_finding(finding: Dict[str, Any]) -> bool` | True for nuclei findings (the cross-tool merge input) sqlmap/dalfox findings are *confirmations*, not independent detections they ride along on the native side |
| `group_key` | `def group_key(finding: Dict[str, Any]) -> Tuple[str, str, str]` | ``(path, vuln_class, param or '')`` grouping key |
| `correlate_tool_findings` | `def correlate_tool_findings(native_findings: Optional[List[Dict[str, Any]]], tool_findings: Optional[List[Dict[str, Any]]]) -> CorrelateResult` | Merge native + tool findings; return merged list and counts |
