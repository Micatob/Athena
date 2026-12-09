<!-- GENERATED FILE - DO NOT EDIT BY HAND.
     Regenerate: python scripts/gen_module_docs.py
     Verify:     python scripts/gen_module_docs.py --check -->

# `tests/test_agent_assessment.py`

> tests/test_agent_assessment.py — Sprints 04/05/06: bounded agent loop.

| Stat | Value |
|---|---|
| Source | `tests/test_agent_assessment.py` |
| Lines | 578 (452 non-blank) |
| SHA-256 | `d7dc0aa71bf924f131a750102210e4a7ef8a9cb0653c209f69232e5f6e58c889` |
| Classes | 10 |
| Module functions | 5 |
| Public methods | 31 |

## Athena-internal imports

- `modules.agent_assessment`
- `modules.engagement`
- `modules.findings`
- `modules.operation_control`
- `modules.orchestration`

## Classes

### `FakeAI` (line 58)

Stands in for AIIntegration._call_llm (Sprint 03 unified interface).

| Method | Signature | Summary |
|---|---|---|

### `TestDecisionAndExecution` (line 134)

| Method | Signature | Summary |
|---|---|---|
| `test_valid_decision_is_produced` | `async def test_valid_decision_is_produced(self)` |  |
| `test_available_tool_is_selected_and_run` | `async def test_available_tool_is_selected_and_run(self)` |  |
| `test_tool_execution_returns_evidence` | `async def test_tool_execution_returns_evidence(self, tmp_path)` |  |

### `TestIterativeLoop` (line 183)

| Method | Signature | Summary |
|---|---|---|
| `test_evidence_is_fed_back_into_next_decision` | `async def test_evidence_is_fed_back_into_next_decision(self, tmp_path)` |  |
| `test_decision_changes_based_on_new_evidence` | `async def test_decision_changes_based_on_new_evidence(self)` |  |
| `test_stops_when_objective_achieved` | `async def test_stops_when_objective_achieved(self)` |  |

### `TestBudgets` (line 236)

| Method | Signature | Summary |
|---|---|---|
| `test_max_iterations_enforced` | `async def test_max_iterations_enforced(self)` |  |
| `test_max_tool_executions_enforced` | `async def test_max_tool_executions_enforced(self)` |  |

### `TestSafetyRejections` (line 279)

| Method | Signature | Summary |
|---|---|---|
| `test_unknown_tool_rejected` | `async def test_unknown_tool_rejected(self)` |  |
| `test_invalid_arguments_rejected` | `async def test_invalid_arguments_rejected(self)` |  |
| `test_out_of_scope_target_rejected` | `async def test_out_of_scope_target_rejected(self)` |  |
| `test_unauthorized_technique_rejected` | `async def test_unauthorized_technique_rejected(self)` |  |

### `TestHumanApproval` (line 341)

| Method | Signature | Summary |
|---|---|---|
| `test_intrusive_tool_requires_human_approval` | `async def test_intrusive_tool_requires_human_approval(self)` |  |
| `test_intrusive_tool_runs_only_with_human_approval` | `async def test_intrusive_tool_runs_only_with_human_approval(self)` |  |
| `test_ai_generated_approval_cannot_bypass` | `async def test_ai_generated_approval_cannot_bypass(self)` | 'approved: true' inside the AI reply changes nothing. |
| `test_missing_approval_channel_fails_closed` | `async def test_missing_approval_channel_fails_closed(self)` |  |

### `TestProviderFailures` (line 400)

| Method | Signature | Summary |
|---|---|---|
| `test_repeated_provider_failures_stop` | `async def test_repeated_provider_failures_stop(self)` |  |
| `test_malformed_reply_is_not_executed` | `async def test_malformed_reply_is_not_executed(self)` |  |
| `test_freeform_action_is_rejected` | `async def test_freeform_action_is_rejected(self)` |  |

### `TestOrchestratorIntegration` (line 445)

| Method | Signature | Summary |
|---|---|---|
| `test_pipeline_stage_list_unchanged` | `def test_pipeline_stage_list_unchanged(self)` |  |
| `test_agent_stage_runs_through_orchestrator` | `async def test_agent_stage_runs_through_orchestrator(self)` |  |
| `test_agent_stage_refuses_without_authorization` | `async def test_agent_stage_refuses_without_authorization(self)` |  |
| `test_agent_stage_blocked_by_scope` | `async def test_agent_stage_blocked_by_scope(self)` |  |

### `TestDecisionContract` (line 501)

| Method | Signature | Summary |
|---|---|---|
| `test_valid_decision_round_trip` | `def test_valid_decision_round_trip(self)` |  |
| `test_unknown_fields_are_dropped_not_executed` | `def test_unknown_fields_are_dropped_not_executed(self)` |  |
| `test_invalid_decisions` | `def test_invalid_decisions(self, payload, error_frag)` |  |

### `TestRegistry` (line 535)

| Method | Signature | Summary |
|---|---|---|
| `test_default_registry_recon_tools_need_no_approval` | `def test_default_registry_recon_tools_need_no_approval(self)` |  |
| `test_intrusive_tools_need_approval` | `def test_intrusive_tools_need_approval(self)` |  |
| `test_unknown_tool_lookup` | `def test_unknown_tool_lookup(self)` |  |
| `test_duplicate_registration_rejected` | `def test_duplicate_registration_rejected(self)` |  |
| `test_argument_validation` | `def test_argument_validation(self, args, ok_frag)` |  |

## Module functions

| Function | Signature | Summary |
|---|---|---|
| `reply` | `def reply(**kwargs)` |  |
| `make_tool` | `def make_tool(name='probe', technique='recon', requires_approval=False, argument_spec=(('target', 'str'),), status='executed', findings=None, raise_exc=None)` |  |
| `make_gate` | `def make_gate(targets=(TARGET,), techniques=None)` |  |
| `make_agent` | `def make_agent(ai, gate, registry, budget=None, approval_fn=None, store=None)` |  |
| `registry_with` | `def registry_with(spec)` |  |
