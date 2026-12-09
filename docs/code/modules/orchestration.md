<!-- GENERATED FILE - DO NOT EDIT BY HAND.
     Regenerate: python scripts/gen_module_docs.py
     Verify:     python scripts/gen_module_docs.py --check -->

# `modules/orchestration.py`

> Athena Module Orchestration Central orchestration mechanism for the assessment pipeline::

| Stat | Value |
|---|---|
| Source | `modules/orchestration.py` |
| Lines | 523 (434 non-blank) |
| SHA-256 | `023192c46bc6c48294d074a4e067f7b194db926cc7860f13c88e5716f388076c` |
| Classes | 5 |
| Module functions | 1 |
| Public methods | 9 |

## Classes

### `StageState` (line 39)

**Bases:** `Enum`

### `StructuredError` (line 55)

**Bases:** `Exception`

Error with a stable code so callers can react without parsing text.

| Method | Signature | Summary |
|---|---|---|
| `to_dict` | `def to_dict(self) -> Dict[str, Any]` |  |

### `StageSpec` (line 89)

Definition of one pipeline stage.

| Method | Signature | Summary |
|---|---|---|
| `to_dict` | `def to_dict(self) -> Dict[str, Any]` |  |

### `StageResult` (line 216)

Structured outcome of one stage execution.

| Method | Signature | Summary |
|---|---|---|
| `to_dict` | `def to_dict(self) -> Dict[str, Any]` |  |

### `PipelineOrchestrator` (line 238)

Runs pipeline stages with isolation, timeout and cancellation.

| Method | Signature | Summary |
|---|---|---|
| `cancel` | `def cancel(self, reason: str='operator cancelled') -> None` |  |
| `cancelled` *(property)* | `def cancelled(self) -> bool` |  |
| `run_stage` | `async def run_stage(self, stage_key: str, runner: StageRunner, timeout_seconds: Optional[float]=None, requires_authorization: bool=False, in_scope: Optional[bool]=None) -> StageResult` | Execute one stage independently and capture its structured result. |
| `run_pipeline` | `async def run_pipeline(self, runners: Dict[str, StageRunner], stages: Optional[List[str]]=None) -> Dict[str, StageResult]` | Run the pipeline in canonical order with failure isolation. |
| `report` | `def report(self) -> Dict[str, Any]` |  |
| `get_stage` | `def get_stage(self, stage_key: str) -> Optional[StageResult]` |  |

## Module functions

| Function | Signature | Summary |
|---|---|---|
| `stage_list` | `def stage_list() -> List[Dict[str, Any]]` | Public registry view (for CLI/API stage enumeration). |
