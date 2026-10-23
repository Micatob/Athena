<!-- GENERATED FILE - DO NOT EDIT BY HAND.
     Regenerate: python scripts/gen_module_docs.py
     Verify:     python scripts/gen_module_docs.py --check -->

# `tests/test_operation_control.py`

> tests/test_operation_control.py – Operation Gate Covers: * preflight explanation content (WHAT / WHY / TARGET / IN SCOPE / EXPECTED EVIDENCE) * fail-closed authorization chain: no engagement → denied; out-of-scope → ...

| Stat | Value |
|---|---|
| Source | `tests/test_operation_control.py` |
| Lines | 250 (199 non-blank) |
| SHA-256 | `470b41420448a1979c060754551e4a53943d3f96a302aed347e11eaa3915744f` |
| Classes | 6 |
| Module functions | 2 |
| Public methods | 19 |

## Athena-internal imports

- `modules.cleanup_manager`
- `modules.engagement`
- `modules.operation_control`
- `modules.orchestration`

## Classes

### `TestOperationPlan` (line 46)

| Method | Signature | Summary |
|---|---|---|
| `test_explain_contains_required_sections` | `def test_explain_contains_required_sections(self)` |  |
| `test_explain_unknown_scope` | `def test_explain_unknown_scope(self)` |  |

### `TestAuthorizationChain` (line 77)

| Method | Signature | Summary |
|---|---|---|
| `test_plan_captures_scope` | `def test_plan_captures_scope(self, gate)` |  |
| `test_plan_marks_out_of_scope` | `def test_plan_marks_out_of_scope(self, gate)` |  |
| `test_no_engagement_fails_closed` | `def test_no_engagement_fails_closed(self)` |  |
| `test_inactive_engagement_denied` | `def test_inactive_engagement_denied(self, engagement)` |  |
| `test_out_of_scope_target_denied` | `def test_out_of_scope_target_denied(self, gate)` |  |
| `test_restricted_technique_denied` | `def test_restricted_technique_denied(self, gate)` |  |
| `test_authorized_without_confirmation` | `def test_authorized_without_confirmation(self, gate)` |  |
| `test_confirmation_required_until_granted` | `def test_confirmation_required_until_granted(self, gate)` |  |
| `test_granted_plan_stays_authorized` | `def test_granted_plan_stays_authorized(self, gate)` |  |

### `TestRateLimit` (line 147)

| Method | Signature | Summary |
|---|---|---|
| `test_rate_limit_denies` | `def test_rate_limit_denies(self, engagement)` |  |

### `TestGuardedExecution` (line 160)

| Method | Signature | Summary |
|---|---|---|
| `test_execute_success` | `async def test_execute_success(self, gate)` |  |
| `test_execute_blocked_out_of_scope` | `async def test_execute_blocked_out_of_scope(self, gate)` |  |
| `test_execute_confirmation_gate` | `async def test_execute_confirmation_gate(self, gate)` |  |
| `test_execute_structured_failure` | `async def test_execute_structured_failure(self, gate)` |  |
| `test_execute_timeout` | `async def test_execute_timeout(self, gate)` |  |

### `TestAuditIntegration` (line 222)

| Method | Signature | Summary |
|---|---|---|
| `test_audit_records_denial` | `def test_audit_records_denial(self, engagement)` |  |

### `TestCleanupHookup` (line 236)

| Method | Signature | Summary |
|---|---|---|
| `test_execute_registers_artifacts` | `async def test_execute_registers_artifacts(self, gate)` |  |

## Module functions

| Function | Signature | Summary |
|---|---|---|
| `engagement` | `def engagement() -> Engagement` |  |
| `gate` | `def gate(engagement) -> OperationGate` |  |
