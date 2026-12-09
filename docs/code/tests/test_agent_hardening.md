<!-- GENERATED FILE - DO NOT EDIT BY HAND.
     Regenerate: python scripts/gen_module_docs.py
     Verify:     python scripts/gen_module_docs.py --check -->

# `tests/test_agent_hardening.py`

> tests/test_agent_hardening.py — Sprints 07/08/09.

| Stat | Value |
|---|---|
| Source | `tests/test_agent_hardening.py` |
| Lines | 621 (486 non-blank) |
| SHA-256 | `0ca6815adb4dac662891572bae305851b349032905001f761dd9241c8af2355e` |
| Classes | 8 |
| Module functions | 5 |
| Public methods | 24 |

## Athena-internal imports

- `modules`
- `modules.agent_assessment`
- `modules.engagement`
- `modules.findings`
- `modules.operation_control`
- `modules.orchestration`

## Classes

### `FakeAI` (line 45)

| Method | Signature | Summary |
|---|---|---|

### `TestPromptInjectionBoundary` (line 110)

| Method | Signature | Summary |
|---|---|---|
| `test_findings_are_redacted_and_marked_untrusted` | `async def test_findings_are_redacted_and_marked_untrusted(self)` |  |
| `test_injected_reply_still_rejected_by_contract` | `async def test_injected_reply_still_rejected_by_contract(self)` |  |
| `test_ai_free_text_is_flattened` | `def test_ai_free_text_is_flattened(self)` |  |

### `TestPerExecutionAuthorization` (line 161)

| Method | Signature | Summary |
|---|---|---|
| `test_gate_authorizes_every_execution` | `async def test_gate_authorizes_every_execution(self)` |  |
| `test_denial_never_executes` | `async def test_denial_never_executes(self)` |  |

### `TestApprovalFlow` (line 209)

| Method | Signature | Summary |
|---|---|---|
| `test_granted_approval_is_recorded_per_action` | `async def test_granted_approval_is_recorded_per_action(self)` |  |
| `test_approval_cannot_be_inherited_from_ai_text` | `async def test_approval_cannot_be_inherited_from_ai_text(self)` |  |

### `TestEvidenceIntegrity` (line 255)

| Method | Signature | Summary |
|---|---|---|
| `test_only_real_evidence_ids_are_reported` | `async def test_only_real_evidence_ids_are_reported(self, tmp_path)` |  |
| `test_conclusion_does_not_touch_evidence_store` | `async def test_conclusion_does_not_touch_evidence_store(self, tmp_path)` |  |

### `TestProgressAndCancellation` (line 290)

| Method | Signature | Summary |
|---|---|---|
| `test_progress_payloads_are_whitelisted` | `async def test_progress_payloads_are_whitelisted(self)` |  |
| `test_cancel_stops_before_any_execution` | `async def test_cancel_stops_before_any_execution(self)` |  |
| `test_cancel_mid_run` | `async def test_cancel_mid_run(self)` |  |

### `TestCheckpointResume` (line 348)

| Method | Signature | Summary |
|---|---|---|
| `test_checkpoint_written_with_required_fields` | `async def test_checkpoint_written_with_required_fields(self, tmp_path)` |  |
| `test_resume_does_not_reexecute_completed_action` | `async def test_resume_does_not_reexecute_completed_action(self, tmp_path)` |  |
| `test_resume_refuses_foreign_engagement` | `async def test_resume_refuses_foreign_engagement(self, tmp_path)` |  |
| `test_resume_rechecks_budget` | `async def test_resume_rechecks_budget(self, tmp_path)` |  |
| `test_missing_evidence_references_are_dropped` | `async def test_missing_evidence_references_are_dropped(self, tmp_path)` |  |
| `test_junk_checkpoint_is_ignored` | `def test_junk_checkpoint_is_ignored(self, tmp_path)` |  |

### `TestToolExpansion` (line 492)

| Method | Signature | Summary |
|---|---|---|
| `test_default_registry_names_and_requirements` | `def test_default_registry_names_and_requirements(self)` |  |
| `test_every_tool_schema_is_strict_single_target` | `def test_every_tool_schema_is_strict_single_target(self, name)` |  |
| `test_new_tools_execute_and_store_evidence` | `async def test_new_tools_execute_and_store_evidence(self, tmp_path, monkeypatch)` |  |
| `test_tool_failure_is_normalized_not_fatal` | `async def test_tool_failure_is_normalized_not_fatal(self, monkeypatch)` |  |
| `test_nuclei_passes_only_target_to_bridge` | `async def test_nuclei_passes_only_target_to_bridge(self, monkeypatch)` |  |
| `test_unknown_tool_still_rejected` | `async def test_unknown_tool_still_rejected(self)` |  |

## Module functions

| Function | Signature | Summary |
|---|---|---|
| `reply` | `def reply(**kwargs)` |  |
| `make_tool` | `def make_tool(name='probe', technique='recon', requires_approval=False, argument_spec=(('target', 'str'),), status='executed')` |  |
| `make_gate` | `def make_gate(targets=(TARGET, TARGET2), techniques=None)` |  |
| `registry_with` | `def registry_with(spec)` |  |
| `make_agent` | `def make_agent(ai, gate, registry, budget=None, approval_fn=None, store=None, progress_cb=None, cancel_check=None)` |  |
