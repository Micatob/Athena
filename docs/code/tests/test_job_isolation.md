<!-- GENERATED FILE - DO NOT EDIT BY HAND.
     Regenerate: python scripts/gen_module_docs.py
     Verify:     python scripts/gen_module_docs.py --check -->

# `tests/test_job_isolation.py`

> tests/test_job_isolation.py — Sprint 10.

| Stat | Value |
|---|---|
| Source | `tests/test_job_isolation.py` |
| Lines | 567 (440 non-blank) |
| SHA-256 | `6152b089d335a2c5803e8ac0a0b7f3789f3db7ddf7fc8b78c0ad697683d0b934` |
| Classes | 7 |
| Module functions | 3 |
| Public methods | 30 |

## Athena-internal imports

- `athena`
- `modules`
- `modules.agent_assessment`
- `modules.engagement`
- `modules.operation_control`
- `modules.scan_store`

## Classes

### `FakeAI` (line 33)

| Method | Signature | Summary |
|---|---|---|

### `TestCancellationIsolation` (line 88)

| Method | Signature | Summary |
|---|---|---|
| `test_threads_have_independent_job_registration` | `def test_threads_have_independent_job_registration(self)` |  |
| `test_cancelling_job_a_does_not_affect_job_b` | `def test_cancelling_job_a_does_not_affect_job_b(self)` |  |
| `test_finishing_job_does_not_clobber_other_registration` | `def test_finishing_job_does_not_clobber_other_registration(self)` | Regression: the old global slot was cleared to None by any job's exit, silently hiding another job's cancellation. |
| `test_unknown_job_id_cannot_cancel_anything` | `def test_unknown_job_id_cannot_cancel_anything(self)` |  |
| `test_finished_job_cannot_be_cancelled` | `def test_finished_job_cannot_be_cancelled(self)` |  |
| `test_cancel_is_idempotent_for_live_jobs` | `def test_cancel_is_idempotent_for_live_jobs(self)` |  |
| `test_check_cancelled_outside_a_job_never_raises` | `def test_check_cancelled_outside_a_job_never_raises(self)` |  |
| `test_agent_runner_cleans_up_after_success` | `async def test_agent_runner_cleans_up_after_success(self, monkeypatch)` |  |
| `test_agent_runner_cleans_up_after_failure` | `async def test_agent_runner_cleans_up_after_failure(self, monkeypatch)` |  |
| `test_agent_runner_cleans_up_after_cancellation` | `async def test_agent_runner_cleans_up_after_cancellation(self, monkeypatch)` |  |
| `test_scan_runner_cleans_up_after_cancellation` | `async def test_scan_runner_cleans_up_after_cancellation(self, monkeypatch)` | Existing scan mechanism still works and cleans up its state. |

### `_FakeStream` (line 294)

| Method | Signature | Summary |
|---|---|---|
| `read` | `async def read(self, n)` |  |

### `_FakeProc` (line 300)

Child that ignores terminate() (forces kill escalation).

| Method | Signature | Summary |
|---|---|---|
| `terminate` | `def terminate(self)` |  |
| `kill` | `def kill(self)` |  |
| `wait` | `async def wait(self)` |  |

### `TestSubprocessLifecycle` (line 335)

| Method | Signature | Summary |
|---|---|---|
| `test_timeout_records_outcome` | `async def test_timeout_records_outcome(self, tmp_path)` |  |
| `test_timeout_escalates_terminate_to_kill` | `async def test_timeout_escalates_terminate_to_kill(self, fake_proc)` | terminate() is ignored by the child -> kill must be used, reaped. |
| `test_cancellation_during_execution_stops_child` | `async def test_cancellation_during_execution_stops_child(self, fake_proc)` | Owner cancelled mid-run: child stopped, cancellation propagates. |
| `test_output_size_is_bounded` | `async def test_output_size_is_bounded(self, tmp_path)` |  |
| `test_small_output_not_truncated` | `async def test_small_output_not_truncated(self, tmp_path)` |  |
| `test_failed_to_start_recorded` | `async def test_failed_to_start_recorded(self, tmp_path)` |  |

### `TestActionOutcomes` (line 401)

| Method | Signature | Summary |
|---|---|---|
| `test_cancel_during_tool_execution_records_and_stops` | `async def test_cancel_during_tool_execution_records_and_stops(self)` |  |
| `test_timeout_outcome_recorded_not_fatal` | `async def test_timeout_outcome_recorded_not_fatal(self)` |  |

### `TestProgressPersistence` (line 460)

| Method | Signature | Summary |
|---|---|---|
| `store` | `def store(self, tmp_path, monkeypatch)` |  |
| `test_record_and_read_back` | `def test_record_and_read_back(self, store)` |  |
| `test_concurrent_jobs_cannot_overwrite_each_other` | `def test_concurrent_jobs_cannot_overwrite_each_other(self, store)` |  |
| `test_history_is_capped_per_job` | `def test_history_is_capped_per_job(self, store)` |  |
| `test_rejects_junk` | `def test_rejects_junk(self, store)` |  |
| `test_update_agent_progress_persists_sanitized_history` | `def test_update_agent_progress_persists_sanitized_history(self, monkeypatch, tmp_path)` |  |
| `test_unknown_job_persists_nothing` | `def test_unknown_job_persists_nothing(self, monkeypatch, tmp_path)` |  |

## Module functions

| Function | Signature | Summary |
|---|---|---|
| `reply` | `def reply(**kwargs)` |  |
| `make_gate` | `def make_gate()` |  |
| `fake_proc` | `def fake_proc(monkeypatch)` |  |
