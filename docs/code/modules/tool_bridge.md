<!-- GENERATED FILE - DO NOT EDIT BY HAND.
     Regenerate: python scripts/gen_module_docs.py
     Verify:     python scripts/gen_module_docs.py --check -->

# `modules/tool_bridge.py`

> modules.tool_bridge.py — adapters for external security tools Athena's own checks are pure Python and need no binaries.  This module adds *optional* external engines (nuclei, sqlmap, dalfox, wafw00f, httpx; ffuf is ...

| Stat | Value |
|---|---|
| Source | `modules/tool_bridge.py` |
| Lines | 1459 (1199 non-blank) |
| SHA-256 | `ad994ed7317d59d4ad6f49af5950d01c60a54ab2b8e8a8ade32436cdce71eec0` |
| Classes | 0 |
| Module functions | 21 |
| Public methods | 0 |

## Module functions

| Function | Signature | Summary |
|---|---|---|
| `find_binary` | `def find_binary(name: str, extra_dirs: Sequence[str]=()) -> Optional[str]` | Locate ``name`` on PATH, then in a few conventional install dirs Returns an absolute path or ``None``; never raises |
| `count_nuclei_errors` | `def count_nuclei_errors(raw: str) -> int` | Count connection/template error events in a nuclei JSONL batch A run that printed errors and zero matches did not *disprove* anything it could not reach the host. Callers need this number so a clean miss and an ... |
| `parse_nuclei_jsonl` | `def parse_nuclei_jsonl(raw: str, target: str) -> List[Dict[str, Any]]` | Turn nuclei JSONL output into Athena findings One finding per matched template/url pair, each carrying the matcher and any extracted value as evidence. Malformed lines are skipped rather than aborting the batch |
| `run_nuclei` | `async def run_nuclei(target: str, binary: Optional[str]=None, severity: str=DEFAULT_SEVERITY, timeout: float=DEFAULT_TIMEOUT, rate_limit: Optional[int]=None, extra_args: Sequence[str]=(), enabled: bool=True) -> Dict[str, Any]` | Scan ``target`` with nuclei and return a structured run summary Never raises. ``status`` is one of ``executed`` / ``unavailable`` / ``failed``; only ``executed`` can carry findings |
| `tool_status` | `async def tool_status(tool: str='nuclei') -> Dict[str, Any]` | Describe an external tool for ``--list-tools`` diagnostics Cheap enough to run on demand: one version call and (for nuclei) a template-directory check. Never raises |
| `nuclei_notice` | `def nuclei_notice(summary: Optional[Dict[str, Any]]) -> str` | One console line describing a nuclei run (or why it did not happen) |
| `parse_sqlmap_stdout` | `def parse_sqlmap_stdout(raw: str, url: str) -> List[Dict[str, Any]]` | Turn sqlmap stdout into Athena findings (evidence-only) One finding per injectable ``Parameter:`` block. Text without a parameter block is never a finding - sqlmap's "looks injectable" chatter without a named parameter ... |
| `sqlmap_candidate_urls` | `def sqlmap_candidate_urls(urls: Sequence[str], limit: int=SQLMAP_MAX_URLS) -> List[str]` | Pick URLs worth handing to sqlmap: query-string params first |
| `run_sqlmap` | `async def run_sqlmap(url: str, binary: Optional[str]=None, timeout: float=SQLMAP_TIMEOUT, extra_args: Sequence[str]=(), enabled: bool=True) -> Dict[str, Any]` | Confirm SQL injection in ``url`` with sqlmap. Never raises |
| `sqlmap_notice` | `def sqlmap_notice(summary: Optional[Dict[str, Any]]) -> str` | One console line describing a sqlmap run |
| `parse_dalfox_json` | `def parse_dalfox_json(raw: str, target: str) -> List[Dict[str, Any]]` | Turn dalfox JSON/JSONL output into Athena findings (V-only) Accepts the ``{"findings": [...]}`` envelope, a bare list, or JSONL (first line ``meta``, rest findings). Malformed lines are skipped |
| `run_dalfox` | `async def run_dalfox(target: str, binary: Optional[str]=None, timeout: float=DALFOX_TIMEOUT, extra_args: Sequence[str]=(), enabled: bool=True) -> Dict[str, Any]` | Scan one URL for XSS with dalfox. Never raises |
| `dalfox_notice` | `def dalfox_notice(summary: Optional[Dict[str, Any]]) -> str` | One console line describing a dalfox run |
| `parse_wafw00f_text` | `def parse_wafw00f_text(raw: str, target: str) -> Dict[str, Any]` | Parse wafw00f stdout. Returns ``{'detected': bool, 'waf': str}`` |
| `parse_wafw00f_json` | `def parse_wafw00f_json(raw: str, target: str) -> Dict[str, Any]` | Parse wafw00f ``-f json`` output; falls back to text parsing |
| `run_wafw00f` | `async def run_wafw00f(target: str, binary: Optional[str]=None, timeout: float=WAFW00F_TIMEOUT, extra_args: Sequence[str]=(), enabled: bool=True) -> Dict[str, Any]` | Fingerprint the WAF in front of ``target``. Never raises A detected WAF is reported as one INFO finding (a tuning signal for payload selection), never as a vulnerability. No WAF means zero findings and an executed ... |
| `wafw00f_notice` | `def wafw00f_notice(summary: Optional[Dict[str, Any]]) -> str` | One console line describing a wafw00f run |
| `parse_httpx_jsonl` | `def parse_httpx_jsonl(raw: str) -> List[Dict[str, Any]]` | Turn httpx ``-json`` output into normalized host records Each record keeps url, status, title, webserver, tech and ip. httpx is recon enrichment - this function never invents vulnerability findings; callers store ... |
| `run_httpx` | `async def run_httpx(target: str, binary: Optional[str]=None, timeout: float=HTTPX_TIMEOUT, extra_args: Sequence[str]=(), enabled: bool=True) -> Dict[str, Any]` | Probe ``target`` with httpx and return normalized host records Never raises and never returns vulnerability findings - hosts go in ``hosts`` for discovery enrichment (technologies -> CVE mapping) |
| `httpx_notice` | `def httpx_notice(summary: Optional[Dict[str, Any]]) -> str` | One console line describing an httpx run |
| `tool_notice` | `def tool_notice(summary: Optional[Dict[str, Any]]) -> str` | Dispatch a run summary to its one-line console notice |
