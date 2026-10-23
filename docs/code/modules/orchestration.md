<!-- GENERATED FILE - DO NOT EDIT BY HAND.
     Regenerate: python scripts/gen_module_docs.py
     Verify:     python scripts/gen_module_docs.py --check -->

# `modules/orchestration.py`

> Athena Module Orchestration Central orchestration mechanism for the assessment pipeline::

| Stat | Value |
|---|---|
| Source | `modules/orchestration.py` |
| Lines | 509 (426 non-blank) |
| SHA-256 | `ef9589769811a4340940d24415a9f537ee5e2a6dfd73bf75bd4db35d387ff876` |
| Classes | 5 |
| Module functions | 1 |
| Public methods | 9 |

## Classes

### `StageState` (line 39)

**Bases:** `Enum`

### `StructuredError` (line 55)

**Bases:** `Exception`

Error with a stable code so callers can react without parsing text

| Method | Signature | Summary |
|---|---|---|
| `to_dict` | `def to_dict(self) -> Dict[str, Any]` |  |

### `StageSpec` (line 89)

Definition of one pipeline stage

| Method | Signature | Summary |
|---|---|---|
| `to_dict` | `def to_dict(self) -> Dict[str, Any]` |  |

### `StageResult` (line 202)

Structured outcome of one stage execution

| Method | Signature | Summary |
|---|---|---|
| `to_dict` | `def to_dict(self) -> Dict[str, Any]` |  |

### `PipelineOrchestrator` (line 224)

Runs pipeline stages with isolation, timeout and cancellation

| Method | Signature | Summary |
|---|---|---|
| `cancel` | `def cancel(self, reason: str='operator cancelled') -> None` |  |
| `cancelled` *(property)* | `def cancelled(self) -> bool` |  |
| `run_stage` | `async def run_stage(self, stage_key: str, runner: StageRunner, timeout_seconds: Optional[float]=None, requires_authorization: bool=False, in_scope: Optional[bool]=None) -> StageResult` | Execute one stage independently and capture its structured result A stage can be run alone (``run_stage``) or as part of the pipeline (``run_pipeline``). ``in_scope=False`` blocks it with ``BLOCKED_BY_SCOPE``; ... |
| `run_pipeline` | `async def run_pipeline(self, runners: Dict[str, StageRunner], stages: Optional[List[str]]=None) -> Dict[str, StageResult]` | Run the pipeline in canonical order with failure isolation A failed stage never aborts the pipeline: unrelated stages still run Stages whose required artifacts are missing become ``BLOCKED_BY_POLICY`` |
| `report` | `def report(self) -> Dict[str, Any]` |  |
| `get_stage` | `def get_stage(self, stage_key: str) -> Optional[StageResult]` |  |

## Module functions

| Function | Signature | Summary |
|---|---|---|
| `stage_list` | `def stage_list() -> List[Dict[str, Any]]` | Public registry view (for CLI/API stage enumeration) |
