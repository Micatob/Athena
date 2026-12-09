<!-- GENERATED FILE - DO NOT EDIT BY HAND.
     Regenerate: python scripts/gen_module_docs.py
     Verify:     python scripts/gen_module_docs.py --check -->

# `tests/test_agent_findings.py`

> tests/test_agent_findings.py — Sprint 12.

| Stat | Value |
|---|---|
| Source | `tests/test_agent_findings.py` |
| Lines | 574 (444 non-blank) |
| SHA-256 | `1bcb80e2a013856a931680c8a3bed7d1bbaceb5f10d6e75090dbd3691ef0e3a0` |
| Classes | 8 |
| Module functions | 6 |
| Public methods | 25 |

## Athena-internal imports

- `athena`
- `modules.agent_assessment`
- `modules.engagement`
- `modules.findings`
- `modules.operation_control`
- `modules.reporting`

## Classes

### `FakeAI` (line 39)

Replies may be callables receiving the store (dynamic evidence ids).

| Method | Signature | Summary |
|---|---|---|

### `TestProposalCreatesFinding` (line 128)

| Method | Signature | Summary |
|---|---|---|
| `test_proposal_creates_finding_with_evidence` | `async def test_proposal_creates_finding_with_evidence(self, tmp_path)` |  |
| `test_missing_registry_fails_closed` | `async def test_missing_registry_fails_closed(self, tmp_path)` |  |

### `TestEvidenceReferences` (line 178)

| Method | Signature | Summary |
|---|---|---|
| `test_unresolvable_evidence_id_rejects_proposal` | `async def test_unresolvable_evidence_id_rejects_proposal(self, tmp_path)` |  |
| `test_foreign_engagement_evidence_rejected` | `async def test_foreign_engagement_evidence_rejected(self, tmp_path)` |  |
| `test_empty_evidence_list_rejected` | `async def test_empty_evidence_list_rejected(self, tmp_path)` |  |
| `test_malformed_proposal_rejected` | `async def test_malformed_proposal_rejected(self, tmp_path)` |  |

### `TestConfirmationLifecycle` (line 251)

| Method | Signature | Summary |
|---|---|---|
| `test_ai_cannot_request_confirmed_label` | `async def test_ai_cannot_request_confirmed_label(self, tmp_path)` |  |
| `test_ai_conclusion_text_never_confirms` | `async def test_ai_conclusion_text_never_confirms(self, tmp_path)` |  |
| `test_confirmation_requires_validated_evidence` | `async def test_confirmation_requires_validated_evidence(self, tmp_path)` |  |
| `test_inconclusive_label_preserved` | `async def test_inconclusive_label_preserved(self, tmp_path)` |  |
| `test_invalid_severity_rejected` | `async def test_invalid_severity_rejected(self, tmp_path)` |  |
| `test_out_of_scope_asset_rejected` | `async def test_out_of_scope_asset_rejected(self, tmp_path)` |  |

### `TestDuplicatesAndResume` (line 349)

| Method | Signature | Summary |
|---|---|---|
| `test_repeated_identical_proposal_deduped` | `async def test_repeated_identical_proposal_deduped(self, tmp_path)` |  |
| `test_resume_does_not_duplicate_findings` | `async def test_resume_does_not_duplicate_findings(self, tmp_path)` |  |

### `TestReportIntegration` (line 397)

| Method | Signature | Summary |
|---|---|---|
| `test_agent_finding_reaches_final_report` | `async def test_agent_finding_reaches_final_report(self, tmp_path)` |  |
| `test_report_marks_validated_vs_unverified` | `def test_report_marks_validated_vs_unverified(self)` |  |
| `test_empty_assessment_produces_no_fabricated_findings` | `async def test_empty_assessment_produces_no_fabricated_findings(self, tmp_path)` |  |
| `test_secrets_redacted_in_findings_and_report` | `async def test_secrets_redacted_in_findings_and_report(self, tmp_path)` |  |
| `test_report_without_agent_findings_is_unchanged` | `def test_report_without_agent_findings_is_unchanged(self)` | Backward compatibility: no agent key -> identical pipeline. |

### `TestGenerateReportIntegration` (line 486)

| Method | Signature | Summary |
|---|---|---|
| `test_generate_report_includes_scoped_agent_findings` | `def test_generate_report_includes_scoped_agent_findings(self, tmp_path, monkeypatch)` |  |
| `test_generate_report_without_engagement_scopes_by_target` | `def test_generate_report_without_engagement_scopes_by_target(self, tmp_path, monkeypatch)` |  |
| `test_generate_report_without_agent_findings_is_clean` | `def test_generate_report_without_agent_findings_is_clean(self, tmp_path, monkeypatch)` |  |

### `TestProposalContract` (line 556)

| Method | Signature | Summary |
|---|---|---|
| `test_proposal_dict_parses` | `def test_proposal_dict_parses(self)` |  |
| `test_non_dict_proposal_is_invalid` | `def test_non_dict_proposal_is_invalid(self)` |  |
| `test_absent_proposal_defaults_none` | `def test_absent_proposal_defaults_none(self)` |  |

## Module functions

| Function | Signature | Summary |
|---|---|---|
| `reply` | `def reply(**kwargs)` |  |
| `proposal_reply` | `def proposal_reply(store, proposal, **kwargs)` | Build a conclude reply whose proposal references a real evidence id. |
| `store_last_id` | `def store_last_id(store)` |  |
| `make_tool` | `def make_tool(name='probe')` |  |
| `make_gate` | `def make_gate()` |  |
| `build` | `def build(tmp_path, replies, *, gate=None, registry=None, finding_registry=None, budget=None)` |  |
