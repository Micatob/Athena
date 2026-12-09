<!-- GENERATED FILE - DO NOT EDIT BY HAND.
     Regenerate: python scripts/gen_module_docs.py
     Verify:     python scripts/gen_module_docs.py --check -->

# `tests/test_vuln_verification.py`

> tests/test_vuln_verification.py — Sprint 14.

| Stat | Value |
|---|---|
| Source | `tests/test_vuln_verification.py` |
| Lines | 637 (496 non-blank) |
| SHA-256 | `4f1159aba17493211f313681efb3bb46cf3d5434e7dc70006b56192ba6c669b5` |
| Classes | 7 |
| Module functions | 9 |
| Public methods | 24 |

## Athena-internal imports

- `modules.agent_assessment`
- `modules.engagement`
- `modules.findings`
- `modules.operation_control`
- `modules.reporting`

## Classes

### `_VulnLabHandler` (line 46)

**Bases:** `BaseHTTPRequestHandler`

Two vulnerable endpoints and two secure controls, local only.

| Method | Signature | Summary |
|---|---|---|
| `log_message` | `def log_message(self, *args)` |  |
| `do_GET` | `def do_GET(self)` |  |

### `FakeAI` (line 132)

| Method | Signature | Summary |
|---|---|---|

### `TestControlledVulnerabilityScenarios` (line 231)

| Method | Signature | Summary |
|---|---|---|
| `test_idor_vulnerable_fixture_supported` | `async def test_idor_vulnerable_fixture_supported(self, tmp_path, vuln_lab)` |  |
| `test_path_traversal_vulnerable_fixture_supported` | `async def test_path_traversal_vulnerable_fixture_supported(self, tmp_path, vuln_lab)` |  |
| `test_secure_control_idor_is_not_proof` | `async def test_secure_control_idor_is_not_proof(self, tmp_path, vuln_lab)` |  |
| `test_secure_control_traversal_is_not_proof` | `async def test_secure_control_traversal_is_not_proof(self, tmp_path, vuln_lab)` |  |

### `TestVerificationRules` (line 314)

| Method | Signature | Summary |
|---|---|---|
| `test_contradictory_evidence_makes_inconclusive` | `async def test_contradictory_evidence_makes_inconclusive(self, tmp_path, vuln_lab)` |  |
| `test_confirmation_requires_existing_validated_evidence` | `async def test_confirmation_requires_existing_validated_evidence(self, tmp_path, vuln_lab)` |  |
| `test_ai_supplied_status_is_ignored` | `async def test_ai_supplied_status_is_ignored(self, tmp_path, vuln_lab)` |  |
| `test_unresolvable_evidence_rejected` | `async def test_unresolvable_evidence_rejected(self, tmp_path, vuln_lab)` |  |
| `test_foreign_engagement_evidence_rejected` | `async def test_foreign_engagement_evidence_rejected(self, tmp_path, vuln_lab)` |  |
| `test_tampered_evidence_fails_integrity_check` | `async def test_tampered_evidence_fails_integrity_check(self, tmp_path, vuln_lab)` |  |
| `test_unknown_finding_rejected` | `async def test_unknown_finding_rejected(self, tmp_path, vuln_lab)` |  |
| `test_same_evidence_support_and_contra_rejected` | `async def test_same_evidence_support_and_contra_rejected(self, tmp_path, vuln_lab)` |  |
| `test_verification_runs_no_tools` | `async def test_verification_runs_no_tools(self, tmp_path, vuln_lab)` | Verification is evidence-only: zero network/tool executions. |
| `test_proof_capable_rules` | `def test_proof_capable_rules(self, tmp_path)` |  |

### `TestVerificationContract` (line 492)

| Method | Signature | Summary |
|---|---|---|
| `test_verification_dict_parses` | `def test_verification_dict_parses(self)` |  |
| `test_non_dict_verification_is_invalid` | `def test_non_dict_verification_is_invalid(self)` |  |
| `test_absent_verification_defaults_none` | `def test_absent_verification_defaults_none(self)` |  |
| `test_unsupported_claim_never_confirms` | `async def test_unsupported_claim_never_confirms(self, tmp_path, vuln_lab)` |  |

### `TestReportQuality` (line 535)

| Method | Signature | Summary |
|---|---|---|
| `test_reports_distinguish_verdicts` | `async def test_reports_distinguish_verdicts(self, tmp_path, vuln_lab)` |  |
| `test_confirmed_finding_reported_as_validated` | `async def test_confirmed_finding_reported_as_validated(self, tmp_path, vuln_lab)` |  |
| `test_final_report_includes_verification_status` | `async def test_final_report_includes_verification_status(self, tmp_path, vuln_lab)` |  |

### `TestAuthorizationPreserved` (line 615)

| Method | Signature | Summary |
|---|---|---|
| `test_foreign_host_fetch_produces_no_findings` | `async def test_foreign_host_fetch_produces_no_findings(self, tmp_path, vuln_lab)` | Scope enforcement is untouched: a fetch to a host outside the engagement cannot create evidence-backed findings. |

## Module functions

| Function | Signature | Summary |
|---|---|---|
| `vuln_lab` | `def vuln_lab()` |  |
| `make_web_fetch` | `def make_web_fetch()` |  |
| `reply` | `def reply(**kwargs)` |  |
| `make_gate` | `def make_gate(base)` |  |
| `build` | `def build(tmp_path, replies, base, gate=None, finding_registry=None, store=None)` |  |
| `fetch_reply` | `def fetch_reply(url)` |  |
| `proposal_reply` | `def proposal_reply(title, evidence_ids, label='suspected', asset='')` |  |
| `verify_reply` | `def verify_reply(finding_id, support, contra=(), steps=())` |  |
| `collect_evidence` | `async def collect_evidence(tmp_path, base, url, title, gate=None, finding_registry=None, store=None)` | Two passes: fetch the URL, then propose on the resulting evidence. |
