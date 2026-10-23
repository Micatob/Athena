<!-- GENERATED FILE - DO NOT EDIT BY HAND.
     Regenerate: python scripts/gen_module_docs.py
     Verify:     python scripts/gen_module_docs.py --check -->

# `tests/test_audit_operations.py`

> tests/test_audit_operations.py – Structured Logging & Auditability Covers: * log_operation schema: every security-relevant event carries operator / engagement_id / target / module / action / timestamp / result / ...

| Stat | Value |
|---|---|
| Source | `tests/test_audit_operations.py` |
| Lines | 305 (247 non-blank) |
| SHA-256 | `71235a2c2ef6501cd7f47d8b169a026d98e1e2f6ae4ecbfef1f3aa3323563d0a` |
| Classes | 5 |
| Module functions | 2 |
| Public methods | 19 |

## Athena-internal imports

- `modules.cleanup_manager`
- `modules.engagement`
- `modules.logging_config`
- `modules.operation_control`
- `modules.orchestration`

## Classes

### `TestStructuredSchema` (line 67)

| Method | Signature | Summary |
|---|---|---|
| `test_log_operation_carries_full_schema` | `def test_log_operation_carries_full_schema(self, audit)` |  |
| `test_log_operation_defaults` | `def test_log_operation_defaults(self, audit)` |  |
| `test_read_trail_parses_events` | `def test_read_trail_parses_events(self, audit)` |  |
| `test_read_trail_filters_and_limits` | `def test_read_trail_filters_and_limits(self, audit)` |  |
| `test_read_trail_missing_file_returns_empty` | `def test_read_trail_missing_file_returns_empty(self, tmp_path)` |  |

### `TestAuditOperationHelper` (line 125)

| Method | Signature | Summary |
|---|---|---|
| `test_none_audit_is_noop` | `def test_none_audit_is_noop(self)` |  |
| `test_full_schema_backend_gets_structured_call` | `def test_full_schema_backend_gets_structured_call(self, audit)` |  |
| `test_legacy_backend_falls_back_to_log_action` | `def test_legacy_backend_falls_back_to_log_action(self)` |  |

### `TestOperationGateAudit` (line 158)

| Method | Signature | Summary |
|---|---|---|
| `test_denied_out_of_scope_event` | `def test_denied_out_of_scope_event(self, engagement, audit)` |  |
| `test_authorized_event` | `def test_authorized_event(self, engagement, audit)` |  |
| `test_confirmation_required_event` | `def test_confirmation_required_event(self, engagement, audit)` |  |
| `test_attempt_and_deny_are_both_recorded` | `def test_attempt_and_deny_are_both_recorded(self, engagement, audit)` |  |
| `test_legacy_audit_backend_still_works` | `def test_legacy_audit_backend_still_works(self, engagement)` |  |

### `TestOrchestratorAudit` (line 220)

| Method | Signature | Summary |
|---|---|---|
| `test_completed_stage_event` | `async def test_completed_stage_event(self, audit)` |  |
| `test_failed_stage_event` | `async def test_failed_stage_event(self, audit)` |  |
| `test_blocked_stage_event` | `async def test_blocked_stage_event(self, audit)` |  |
| `test_pipeline_dependency_gate_is_audited` | `async def test_pipeline_dependency_gate_is_audited(self, audit)` |  |

### `TestCleanupAudit` (line 281)

| Method | Signature | Summary |
|---|---|---|
| `test_registration_event` | `def test_registration_event(self, audit, tmp_path)` |  |
| `test_cleanup_event` | `def test_cleanup_event(self, audit, tmp_path)` |  |

## Module functions

| Function | Signature | Summary |
|---|---|---|
| `audit` | `def audit(tmp_path)` | AuditLogger writing to a temp file, with handlers cleaned up. |
| `engagement` | `def engagement() -> Engagement` |  |
