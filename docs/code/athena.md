<!-- GENERATED FILE - DO NOT EDIT BY HAND.
     Regenerate: python scripts/gen_module_docs.py
     Verify:     python scripts/gen_module_docs.py --check -->

# `athena.py`

> _(no module docstring - consider adding one)_

| Stat | Value |
|---|---|
| Source | `athena.py` |
| Lines | 5004 (4328 non-blank) |
| SHA-256 | `51efa638ddfd9e05b8549cf03a5b0bc2736f76737ef48cb43d324bd047553aa2` |
| Classes | 3 |
| Module functions | 29 |
| Public methods | 7 |

## Athena-internal imports

- `modules`
- `modules.ai_integration`
- `modules.athena_agent_integration`
- `modules.attack_path`
- `modules.auth_session`
- `modules.bruteforce`
- `modules.checkpoint`
- `modules.cleanup_manager`
- `modules.console`
- `modules.correlation`
- `modules.cve_mapper`
- `modules.discovery`
- `modules.engagement`
- `modules.exploitation_runner`
- `modules.findings`
- `modules.framework_config`
- `modules.graph_lite`
- `modules.headless_crawl`
- `modules.kev`
- `modules.logging_config`
- `modules.operation_control`
- `modules.operations_guide`
- `modules.orchestration`
- `modules.plugin_system`
- `modules.post_exploitation`
- `modules.post_exploitation.orchestrator`
- `modules.post_exploitation.payloads`
- `modules.post_exploitation.session`
- `modules.protocol_scanner`
- `modules.recon_orchestrator`
- `modules.reporting`
- `modules.roe`
- `modules.scan_store`
- `modules.settings_registry`
- `modules.tool_bridge`
- `modules.vulnerability_scanner`
- `modules.waf_detector`

## Classes

### `ScanState` (line 62)

| Method | Signature | Summary |
|---|---|---|
| `save` | `def save(self)` |  |
| `load` | `def load(cls) -> Optional['ScanState']` |  |
| `clear` | `def clear(self)` |  |

### `ProgressBar` (line 473)

| Method | Signature | Summary |
|---|---|---|
| `update` | `def update(self, n: int=1)` |  |
| `close` | `def close(self)` |  |

### `_TokenBucketLimiter` (line 4092)

Small dependency-free sliding-window rate limiter keyed per client

| Method | Signature | Summary |
|---|---|---|
| `parse` | `def parse(limit_str: str) -> Optional[tuple]` | Parse 'N per second/minute/hour/day' -> (limit, window_seconds) |
| `allow` | `def allow(self, key: str, limit_str: str) -> bool` |  |

## Module functions

| Function | Signature | Summary |
|---|---|---|
| `parse_args` | `def parse_args() -> argparse.Namespace` |  |
| `expand_targets` | `def expand_targets(target_str: str) -> List[str]` |  |
| `load_targets_from_file` | `def load_targets_from_file(filepath: str) -> List[str]` |  |
| `resolve_targets` | `def resolve_targets(args) -> List[str]` |  |
| `parse_ports` | `def parse_ports(port_str: str) -> List[int]` |  |
| `run_discovery` | `async def run_discovery(target: str, output_format: str='html', scan_types: List[str]=None, ports: List[int]=None, concurrent: int=200, rate: int=1000, jitter: int=0, stages: List[str]=None, auth: AuthContext=None) -> Dict[str, Any]` |  |
| `run_waf_gate` | `async def run_waf_gate(target: str, args=None) -> Dict[str, Any]` | WAF detection FIRST — before discovery, scanning or bruteforce Runs the native detector (no binary needed) and, when installed, wafw00f for a richer fingerprint. Returns a dict stored on ``discovery_results['waf']`` and ... |
| `show_tool_status` | `async def show_tool_status() -> None` | Print the external tools Athena can call, then return |
| `run_vuln_scan` | `async def run_vuln_scan(target: str, urls: List[str]=None, stealth: bool=False, waf_info: Dict[str, Any]=None, resume_completed: Set[str]=None, progress_cb=None, auth: AuthContext=None) -> List[Dict[str, Any]]` |  |
| `run_external_scan` | `async def run_external_scan(target: str, stealth: bool=False, args: argparse.Namespace=None, native_findings: List[Dict[str, Any]]=None) -> Optional[Dict[str, Any]]` | Run external template engines (nuclei) and report what happened A missing binary prints one line and returns ``None`` - the scan then continues exactly as it did before the tool bridge existed. Findings returned here ... |
| `run_extended_tools` | `async def run_extended_tools(target: str, args: argparse.Namespace=None, scan_urls: List[str]=None) -> List[Dict[str, Any]]` | Run sqlmap/dalfox/wafw00f/httpx and report what happened Each engine is optional: a missing binary prints one skip line and the scan continues exactly as before. Evidence-backed findings (sqlmap, dalfox) use the ... |
| `run_bruteforce` | `async def run_bruteforce(target: str, discovery_results: Dict[str, Any]=None) -> Dict[str, Any]` |  |
| `run_enumeration` | `async def run_enumeration(target: str, ports: List[int]=None) -> Dict[str, Any]` |  |
| `run_cve_mapping` | `async def run_cve_mapping(technologies: List[Dict[str, Any]]) -> List[VersionCVEResult]` |  |
| `generate_report` | `def generate_report(target: str, discovery: Dict[str, Any], vulnerabilities: List[Dict[str, Any]], bruteforce: Dict[str, Any]=None, enumeration: Dict[str, Any]=None, cve_results: List[VersionCVEResult]=None, output_format: str='html', output_path: str=None, ai_analysis: Dict[str, Any]=None, exploitation: Dict[str, Any]=None, external_tools: List[Dict[str, Any]]=None, correlation: Dict[str, Any]=None, athena_agent_results: Dict[str, Any]=None) -> str` |  |
| `split_fix_steps` | `def split_fix_steps(steps: Any) -> tuple` | Split fix steps into ``(ordered steps, verification step)`` FIX_KB entries end with the probe that proves the weakness is closed Pulling it out lets the report show "do this in order" separately from "proof the fix ... |
| `format_compliance_html` | `def format_compliance_html(compliance: Any) -> str` | Readable compliance block for the HTML report The raw JSON dump this replaces told a pentester nothing: statuses with no scope, no meaning and no next action. Each framework now renders as status -> what that status ... |
| `ai_filter_notice` | `def ai_filter_notice(original: int, kept: int, filtered: int) -> str` | Console line saying exactly what AI triage did to the finding set |
| `ai_degraded_notice` | `def ai_degraded_notice(failures: int, by: Dict[str, Any]=None) -> str` | Console line for partial provider failures (404, rate limit, ...) |
| `print_ai_degraded` | `def print_ai_degraded(ai_analysis: Dict[str, Any]) -> int` | Emit the AI-degraded notice for an analysis run; returns the count |
| `run_ai_analysis` | `async def run_ai_analysis(target: str, discovery: Dict[str, Any], vulnerabilities: List[Dict[str, Any]], context: Optional[Dict[str, Any]]=None) -> Dict[str, Any]` | Optional AI-assisted analysis of scan results (Gemini / Groq / OpenRouter / DeepSeek) |
| `run_auto_exploitation` | `async def run_auto_exploitation(target: str, vulnerabilities: List[Dict[str, Any]], args: argparse.Namespace, waf_info: Dict[str, Any]=None, auth: AuthContext=None, known_reachable: bool=False) -> Dict[str, Any]` | Verify detected vulnerabilities automatically, inside engagement scope Returns the runner summary (``status``/``confirmed``/``possible``/ ``inconclusive``/``attempts``) so the report and the post-exploitation stage can ... |
| `run_coverage_stage` | `async def run_coverage_stage(target: str, args: argparse.Namespace, discovery_results: Dict[str, Any], ckpt=None, _pre_auth: AuthContext=None)` | Authenticated login + headless-browser crawl (Prompt B - Coverage) Returns ``(auth_ctx_or_None, headless_summary_dict)``. Never raises; every failure degrades to anonymous/static-crawl output. Credentials never touch ... |
| `run_scan_session` | `async def run_scan_session(targets: List[str], args: argparse.Namespace) -> None` |  |
| `run_post_exploitation` | `async def run_post_exploitation(targets: List[str], args: argparse.Namespace) -> None` |  |
| `create_app` | `def create_app(safe_mode: bool=True) -> Flask` | Build the Athena Flask application (no server started) |
| `run_web_server` | `def run_web_server(safe_mode: bool=True, host: str=None, port: int=None, debug: bool=False) -> Flask` | Create and run the Athena REST API server. Returns the Flask app |
| `run_pipeline_stages` | `async def run_pipeline_stages(targets: List[str], args: argparse.Namespace) -> None` | Execute selected pipeline stages under the orchestrator Each stage runs independently and fails without aborting the pipeline With ``--preflight`` every stage is first explained (WHAT / WHY / TARGET / IN SCOPE / ... |
| `main` | `async def main()` |  |
