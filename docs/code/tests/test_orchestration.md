<!-- GENERATED FILE - DO NOT EDIT BY HAND.
     Regenerate: python scripts/gen_module_docs.py
     Verify:     python scripts/gen_module_docs.py --check -->

# `tests/test_orchestration.py`

> tests/test_orchestration.py – Pipeline Orchestrator Covers: * stage registry (canonical order, 11 stages, artifact contracts) * structured errors (stable codes, serializable dicts) * single-stage execution: success / ...

| Stat | Value |
|---|---|
| Source | `tests/test_orchestration.py` |
| Lines | 287 (230 non-blank) |
| SHA-256 | `e5e499e4f5050671084e3c8c3a1b5cbb9c17ba1b6b5d070334e86be0a74493d0` |
| Classes | 4 |
| Module functions | 1 |
| Public methods | 22 |

## Athena-internal imports

- `modules.orchestration`

## Classes

### `TestStageRegistry` (line 40)

| Method | Signature | Summary |
|---|---|---|
| `test_canonical_order` | `def test_canonical_order(self)` |  |
| `test_all_ten_states_are_defined` | `def test_all_ten_states_are_defined(self)` |  |
| `test_stage_artifact_contracts` | `def test_stage_artifact_contracts(self)` |  |
| `test_stage_list_is_serializable` | `def test_stage_list_is_serializable(self)` |  |
| `test_reporting_depends_on_impact` | `def test_reporting_depends_on_impact(self)` |  |

### `TestStructuredError` (line 92)

| Method | Signature | Summary |
|---|---|---|
| `test_fields` | `def test_fields(self)` |  |
| `test_to_dict_round_trip` | `def test_to_dict_round_trip(self)` |  |

### `TestSingleStageExecution` (line 110)

| Method | Signature | Summary |
|---|---|---|
| `test_success` | `async def test_success(self, orchestrator)` |  |
| `test_failure_is_captured_not_raised` | `async def test_failure_is_captured_not_raised(self, orchestrator)` |  |
| `test_unexpected_exception_wraps` | `async def test_unexpected_exception_wraps(self, orchestrator)` |  |
| `test_timeout` | `async def test_timeout(self, orchestrator)` |  |
| `test_default_timeout` | `async def test_default_timeout(self, orchestrator)` |  |
| `test_out_of_scope_blocks_without_running` | `async def test_out_of_scope_blocks_without_running(self, orchestrator)` |  |
| `test_requires_authorization_without_running` | `async def test_requires_authorization_without_running(self, orchestrator)` |  |
| `test_cancel_skips_execution` | `async def test_cancel_skips_execution(self, orchestrator)` |  |
| `test_non_independent_stage_blocked` | `async def test_non_independent_stage_blocked(self, orchestrator)` |  |
| `test_result_survives_repeated_runs` | `async def test_result_survives_repeated_runs(self, orchestrator)` |  |

### `TestPipelineExecution` (line 209)

| Method | Signature | Summary |
|---|---|---|
| `test_successful_pipeline_handoff` | `async def test_successful_pipeline_handoff(self, orchestrator)` |  |
| `test_failed_stage_does_not_abort_pipeline` | `async def test_failed_stage_does_not_abort_pipeline(self, orchestrator)` |  |
| `test_missing_dependency_blocks_stage` | `async def test_missing_dependency_blocks_stage(self, orchestrator)` |  |
| `test_missing_runner_is_failed` | `async def test_missing_runner_is_failed(self, orchestrator)` |  |
| `test_report_counts` | `async def test_report_counts(self, orchestrator)` |  |

## Module functions

| Function | Signature | Summary |
|---|---|---|
| `orchestrator` | `def orchestrator() -> PipelineOrchestrator` |  |
