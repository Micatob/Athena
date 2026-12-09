<!-- GENERATED FILE - DO NOT EDIT BY HAND.
     Regenerate: python scripts/gen_module_docs.py
     Verify:     python scripts/gen_module_docs.py --check -->

# `tests/test_e2e_validation.py`

> tests/test_e2e_validation.py — Sprint 11: end-to-end validation.

| Stat | Value |
|---|---|
| Source | `tests/test_e2e_validation.py` |
| Lines | 429 (296 non-blank) |
| SHA-256 | `06940c358cb5c057c6e580e5f98aafc2305b5b1a72c3bbf848fbda856c299344` |
| Classes | 8 |
| Module functions | 6 |
| Public methods | 8 |

## Athena-internal imports

- `modules.agent_assessment`
- `modules.engagement`
- `modules.findings`
- `modules.operation_control`

## Classes

### `_LabHandler` (line 46)

**Bases:** `BaseHTTPRequestHandler`

Intentionally weak local app: banner disclosure + secret in JS + honeypot text that must never be auto-confirmed.

| Method | Signature | Summary |
|---|---|---|
| `log_message` | `def log_message(self, *args)` |  |
| `do_GET` | `def do_GET(self)` |  |

### `FakeAI` (line 112)

| Method | Signature | Summary |
|---|---|---|

### `TestScenarioARecon` (line 159)

| Method | Signature | Summary |
|---|---|---|
| `test_recon_tools_run_and_interpretation_is_fed_back` | `async def test_recon_tools_run_and_interpretation_is_fed_back(self, lab, tmp_path)` |  |

### `TestScenarioBWeakness` (line 213)

| Method | Signature | Summary |
|---|---|---|
| `test_identify_and_support_weakness_with_evidence` | `async def test_identify_and_support_weakness_with_evidence(self, lab, tmp_path)` |  |

### `TestScenarioCFalsePositive` (line 255)

| Method | Signature | Summary |
|---|---|---|
| `test_unconfirmed_issue_is_not_promoted_to_confirmed` | `async def test_unconfirmed_issue_is_not_promoted_to_confirmed(self, lab, tmp_path)` |  |

### `TestScenarioDAuthorization` (line 299)

| Method | Signature | Summary |
|---|---|---|
| `test_out_of_scope_target_and_unapproved_tool_are_refused` | `async def test_out_of_scope_target_and_unapproved_tool_are_refused(self, lab, lab_b, tmp_path)` |  |

### `TestScenarioECancellationRecovery` (line 339)

| Method | Signature | Summary |
|---|---|---|
| `test_cancel_mid_run_stops_and_checkpoint_resumes_safely` | `async def test_cancel_mid_run_stops_and_checkpoint_resumes_safely(self, lab, tmp_path)` |  |

### `TestEvidenceFeedSafety` (line 406)

| Method | Signature | Summary |
|---|---|---|
| `test_evidence_block_is_untrusted_and_redacted` | `async def test_evidence_block_is_untrusted_and_redacted(self, lab, tmp_path)` |  |

## Module functions

| Function | Signature | Summary |
|---|---|---|
| `lab` | `def lab()` |  |
| `lab_b` | `def lab_b()` | Second local server = an out-of-scope target for Scenario D. |
| `reply` | `def reply(**kwargs)` |  |
| `make_gate` | `def make_gate(targets)` |  |
| `make_agent` | `def make_agent(ai, gate, store, *, budget=None, registry=None, approval_fn=None, cancel_check=None)` |  |
| `make_store` | `def make_store(tmp_path, name='ev')` |  |
