<!-- GENERATED FILE - DO NOT EDIT BY HAND.
     Regenerate: python scripts/gen_module_docs.py
     Verify:     python scripts/gen_module_docs.py --check -->

# `modules/agent_assessment.py`

> Bounded Autonomous Assessment Agent (Sprints 04/05/06) A *bounded* reasoning loop that turns Athena's AI integration into a decision-maker over Athena's **existing, registered** tools:

| Stat | Value |
|---|---|
| Source | `modules/agent_assessment.py` |
| Lines | 1672 (1347 non-blank) |
| SHA-256 | `e19f0237fdb2d49d822fdbe2d59d6cb7166cdd0a69074de7f1c396f8546fa4de` |
| Classes | 6 |
| Module functions | 4 |
| Public methods | 11 |

## Athena-internal imports

- `modules`
- `modules.ai_integration`
- `modules.discovery`
- `modules.findings`
- `modules.js_recon`
- `modules.operation_control`
- `modules.orchestration`

## Classes

### `AgentDecision` (line 92)

One validated AI decision.

| Method | Signature | Summary |
|---|---|---|
| `from_dict` | `def from_dict(cls, data: Any) -> 'AgentDecision'` | Validate an AI payload against the decision contract. |
| `to_dict` | `def to_dict(self) -> Dict[str, Any]` |  |

### `AgentBudget` (line 212)

Hard execution limits for one agent assessment (safe defaults).

| Method | Signature | Summary |
|---|---|---|
| `from_env` | `def from_env(cls) -> 'AgentBudget'` |  |

### `AgentCheckpoint` (line 240)

Serializable snapshot of one in-progress assessment.

| Method | Signature | Summary |
|---|---|---|
| `to_dict` | `def to_dict(self) -> Dict[str, Any]` |  |
| `from_dict` | `def from_dict(cls, data: Any) -> Optional['AgentCheckpoint']` | Parse a checkpoint; returns None for junk/unknown versions. |

### `AgentToolSpec` (line 352)

One tool the agent is allowed to select.

| Method | Signature | Summary |
|---|---|---|
| `validate_arguments` | `def validate_arguments(self, arguments: Dict[str, Any]) -> Tuple[bool, str]` | Validate shape/types before execution; reject unknown arguments. |

### `AgentToolRegistry` (line 400)

Explicit allowlist of tools the agent may select.  Nothing else runs.

| Method | Signature | Summary |
|---|---|---|
| `register` | `def register(self, spec: AgentToolSpec) -> None` |  |
| `names` | `def names(self) -> List[str]` |  |
| `get` | `def get(self, name: str) -> Optional[AgentToolSpec]` |  |
| `describe` | `def describe(self) -> List[Dict[str, Any]]` | Tool catalogue for the prompt (names only - no code, no shell). |

### `AgentAssessment` (line 567)

Bounded AI-driven assessment loop over gated, registered tools.

| Method | Signature | Summary |
|---|---|---|
| `run` | `async def run(self, objective: str, targets: List[str], findings: Optional[List[Dict[str, Any]]]=None, checkpoint_path: Optional[str]=None) -> Dict[str, Any]` | Run the bounded reasoning loop; returns a structured report. |

## Module functions

| Function | Signature | Summary |
|---|---|---|
| `save_checkpoint` | `def save_checkpoint(path: str, checkpoint: AgentCheckpoint) -> bool` | Atomic checkpoint write (tmp + rename). Never raises. |
| `load_checkpoint` | `def load_checkpoint(path: str) -> Optional[AgentCheckpoint]` | Read a checkpoint; None when missing/junk/unknown version. |
| `default_agent_registry` | `def default_agent_registry(include_intrusive: bool=True) -> AgentToolRegistry` | Existing, safe Athena tools the agent may select. |
| `run_agent_stage` | `async def run_agent_stage(orchestrator: Any, agent: AgentAssessment, objective: str, targets: List[str], findings: Optional[List[Dict[str, Any]]]=None, *, authorized: bool=True, in_scope: bool=True, timeout_seconds: Optional[float]=None, checkpoint_path: Optional[str]=None) -> Any` | Run the agent loop as an orchestrator stage. |
