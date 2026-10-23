<!-- GENERATED FILE - DO NOT EDIT BY HAND.
     Regenerate: python scripts/gen_module_docs.py
     Verify:     python scripts/gen_module_docs.py --check -->

# `modules/reporting.py`

> _(no module docstring - consider adding one)_

| Stat | Value |
|---|---|
| Source | `modules/reporting.py` |
| Lines | 3251 (2902 non-blank) |
| SHA-256 | `96cc5da8782566a775a80064a971a60aab511efa46f5df7b8a166d510cc6d78d` |
| Classes | 1 |
| Module functions | 7 |
| Public methods | 11 |

## Athena-internal imports

- `modules`
- `modules.cve_mapper`

## Classes

### `ReportGenerator` (line 1070)

Professional report generator focused on security auditing and remediation

| Method | Signature | Summary |
|---|---|---|
| `generate_comprehensive_report` | `def generate_comprehensive_report(self, results: Dict[str, Any]) -> Dict[str, Any]` | Generate comprehensive penetration test report with professional auditor focus |
| `generate_recommendations` | `def generate_recommendations(self, vulnerabilities: List[Dict]) -> List[Dict]` | One consolidated, concrete fix per weakness class detected Design rules (each one fixes a bug seen in live reports): |
| `generate_tech_suggestions` | `def generate_tech_suggestions(self, technologies: List[str], technologies_with_confidence: List[Dict]=None) -> List[Dict]` | Generate technology-specific hardening suggestions |
| `generate_cve_lookup` | `def generate_cve_lookup(self, technologies: List[str], technologies_with_confidence: List[Dict]=None) -> List[Dict]` | Map detected versioned technologies to known CVEs using live NVD API + curated fallback |
| `generate_remediation_plan` | `def generate_remediation_plan(self, vulnerabilities: List[Dict]) -> Dict` | Generate detailed multi-phase remediation plan |
| `export_to_csv` | `def export_to_csv(self, results: Dict[str, Any], filename: str) -> None` | Export vulnerabilities to standard CSV |
| `export_to_sarif` | `def export_to_sarif(self, results: Dict[str, Any], filename: str) -> None` | Export vulnerabilities to SARIF 2.1.0 (VS Code / GitHub code scanning) |
| `export_to_xml` | `def export_to_xml(self, results: Dict[str, Any], filename: str) -> None` | Export results to XML |
| `generate_offensive_guide` | `def generate_offensive_guide(self, results: Dict[str, Any]) -> str` | Generate a markdown guide on next offensive testing steps based on findings |
| `export_to_json` | `def export_to_json(self, results: Dict[str, Any], filename: str) -> None` |  |
| `generate_pdf_report` | `def generate_pdf_report(self, results: Dict[str, Any], filename: str) -> bool` | Generate a PDF report from scan results using reportlab |

## Module functions

| Function | Signature | Summary |
|---|---|---|
| `resolve_fix` | `def resolve_fix(vuln_type: Any) -> Tuple[str, str]` | Map a detected finding type to ``(issue label, concrete fix)`` Matching is a case-insensitive substring test against FIX_KB in table order, so the most specific class wins (``NoSQL Injection`` before ``SQL Injection``). ... |
| `is_verify_step` | `def is_verify_step(step: Any) -> bool` | True when a fix step is the "prove it is closed" re-test step |
| `fix_steps` | `def fix_steps(fix: Any) -> List[str]` | Split a fix paragraph into short, numbered, training-friendly steps FIX_KB entries are written as "change this -> harden that -> re-test to prove it": this splits them so a trainee can follow them one at a time A ... |
| `mask_paths` | `def mask_paths(text: Any) -> str` | Collapse the operator's home directory to ``~`` in report output Engines are reported by path (``.../sqlmap.py``), which is genuinely useful when reproducing a run - but a client-facing report must not leak the username ... |
| `mask_paths_deep` | `def mask_paths_deep(value: Any, depth: int=0) -> Any` | ``mask_paths`` over every string in a nested dict/list/tuple report |
| `is_false_positive_finding` | `def is_false_positive_finding(v: Any) -> bool` | True when a finding carries an explicit false-positive marker Only explicit markers count: ``false_positive is True`` (operator or lifecycle triage) or ``state == 'false_positive'`` (FindingState value) AI hypotheses, ... |
| `build_sarif` | `def build_sarif(target: Any, vulnerabilities: Any) -> Dict[str, Any]` | Build a SARIF 2.1.0 log from Athena findings (pure, never raises) Shared by live ``export_to_sarif`` and history re-exports so the VS Code extension and GitHub code scanning see identical rule ids Non-dict findings are ... |
