<!-- GENERATED FILE - DO NOT EDIT BY HAND.
     Regenerate: python scripts/gen_module_docs.py
     Verify:     python scripts/gen_module_docs.py --check -->

# `modules/operation_control.py`

> Athena Safety & Operator Control Explicit operator controls for sensitive assessment operations

| Stat | Value |
|---|---|
| Source | `modules/operation_control.py` |
| Lines | 458 (372 non-blank) |
| SHA-256 | `d0022bde5457ce1d392c1ba6ac2bb28782ab4372f9db6114b8f20991dffa6dda` |
| Classes | 4 |
| Module functions | 1 |
| Public methods | 11 |

## Classes

### `OperationPlan` (line 46)

A preflight description of one sensitive operation

| Method | Signature | Summary |
|---|---|---|
| `explain` | `def explain(self) -> str` | Human-readable preflight explanation (WHAT/WHY/TARGET/IN SCOPE/ EXPECTED EVIDENCE) |
| `to_dict` | `def to_dict(self) -> Dict[str, Any]` |  |

### `AuthorizationResult` (line 116)

Outcome of an authorization attempt

| Method | Signature | Summary |
|---|---|---|
| `to_dict` | `def to_dict(self) -> Dict[str, Any]` |  |

### `ToolConfirmationPolicy` (line 133)

Per-tool human-in-the-loop gate (Athena native, safe defaults) Dangerous tools pause for Allow/Deny unless auto_approve is set (labs only) Non-dangerous tools always pass. Never raises

| Method | Signature | Summary |
|---|---|---|
| `needs_confirmation` | `def needs_confirmation(self, tool: str) -> bool` |  |
| `grant` | `def grant(self, tool: str, target: str='') -> None` |  |
| `is_granted` | `def is_granted(self, tool: str, target: str='') -> bool` |  |
| `check` | `def check(self, tool: str, target: str='') -> Dict[str, Any]` |  |

### `OperationGate` (line 171)

Fail-closed gate enforcing safety and operator controls

| Method | Signature | Summary |
|---|---|---|
| `plan` | `def plan(self, action: str, rationale: str, target: str, technique: str='', expected_evidence: Optional[List[str]]=None, requires_confirmation: bool=False) -> OperationPlan` |  |
| `explain` | `def explain(self, plan: OperationPlan) -> str` |  |
| `authorize` | `def authorize(self, plan: OperationPlan, confirmation: bool=False) -> AuthorizationResult` | Run the full gate chain; returns the first denial encountered Chain: hard-guardrail → engagement → scope → RoE → capability → tool-confirmation → confirmation → rate limit |
| `execute` | `async def execute(self, plan: OperationPlan, fn: Callable[[], Awaitable[Any]], timeout_seconds: float=0, confirmation: bool=False, cleanup_registrations: Optional[List[str]]=None) -> Dict[str, Any]` | Run ``fn`` under the full gate; returns a structured outcome Never raises for operational failures: the outcome carries ``state`` + optional ``error`` (a ``StructuredError`` dict) |

## Module functions

| Function | Signature | Summary |
|---|---|---|
| `create_operation_gate` | `def create_operation_gate(engagement=None, operator: str='', rate_limiter=None, audit=None, cleanup=None) -> OperationGate` | Convenience factory for an operation gate |
