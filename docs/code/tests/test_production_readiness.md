<!-- GENERATED FILE - DO NOT EDIT BY HAND.
     Regenerate: python scripts/gen_module_docs.py
     Verify:     python scripts/gen_module_docs.py --check -->

# `tests/test_production_readiness.py`

> tests/test_production_readiness.py - production hardening for the new subsystem Consolidated checklist tests covering the production-readiness items that are specific to the orchestration / operator-control / cleanup / ...

| Stat | Value |
|---|---|
| Source | `tests/test_production_readiness.py` |
| Lines | 289 (228 non-blank) |
| SHA-256 | `cf6ef1df8c14a4be2d30bea9d84d3816ff00d7912b13a639099055d0b3b30cf8` |
| Classes | 4 |
| Module functions | 0 |
| Public methods | 13 |

## Athena-internal imports

- `modules.cleanup_manager`
- `modules.engagement`
- `modules.logging_config`
- `modules.operation_control`
- `modules.orchestration`

## Classes

### `TestUnknownStageKeys` (line 38)

| Method | Signature | Summary |
|---|---|---|
| `test_unknown_stage_rejected` | `async def test_unknown_stage_rejected(self)` |  |
| `test_unknown_stage_never_executes_runner` | `async def test_unknown_stage_never_executes_runner(self)` |  |
| `test_unknown_stage_in_pipeline_fails_isolated` | `async def test_unknown_stage_in_pipeline_fails_isolated(self)` |  |
| `test_unknown_stage_audited` | `async def test_unknown_stage_audited(self, tmp_path)` |  |

### `TestRecovery` (line 97)

| Method | Signature | Summary |
|---|---|---|
| `test_failed_stage_recovers_on_rerun` | `async def test_failed_stage_recovers_on_rerun(self)` |  |
| `test_pipeline_continues_after_failed_known_stage` | `async def test_pipeline_continues_after_failed_known_stage(self)` |  |
| `test_gate_denial_is_recoverable` | `async def test_gate_denial_is_recoverable(self)` | An operator can re-plan and succeed after a denial. |

### `TestCleanupHardening` (line 184)

| Method | Signature | Summary |
|---|---|---|
| `test_empty_path_rejected` | `def test_empty_path_rejected(self)` |  |
| `test_concurrent_registration_and_cleanup` | `def test_concurrent_registration_and_cleanup(self, tmp_path)` |  |
| `test_concurrent_stage_execution` | `async def test_concurrent_stage_execution(self)` |  |

### `TestAuditSecretHandling` (line 246)

| Method | Signature | Summary |
|---|---|---|
| `test_details_redacted_in_trail` | `def test_details_redacted_in_trail(self, tmp_path)` |  |
| `test_clean_events_unchanged` | `def test_clean_events_unchanged(self, tmp_path)` |  |
| `test_failed_stage_error_leaks_no_secret` | `async def test_failed_stage_error_leaks_no_secret(self, tmp_path)` |  |
