<!-- GENERATED FILE - DO NOT EDIT BY HAND.
     Regenerate: python scripts/gen_module_docs.py
     Verify:     python scripts/gen_module_docs.py --check -->

# `modules/athena_agent_integration.py`

> Athena Agent Integration Athena's agent-based vulnerability assessment workflow:

| Stat | Value |
|---|---|
| Source | `modules/athena_agent_integration.py` |
| Lines | 669 (532 non-blank) |
| SHA-256 | `49b7697b495dee004a25e8aa8894818c858da9056826f084e67bf9b21eedfe8d` |
| Classes | 6 |
| Module functions | 0 |
| Public methods | 10 |

## Athena-internal imports

- `modules.ai_integration`
- `modules.console`
- `modules.logging_config`

## Classes

### `AthenaAgentConfig` (line 106)

Runtime configuration for Athena-style agent scanning

| Method | Signature | Summary |
|---|---|---|
| `from_env` | `def from_env(cls) -> 'AthenaAgentConfig'` |  |

### `AgentTask` (line 156)

One unit of work delegated to an Athena-style child agent

### `AgentCoordinationState` (line 174)

Persisted coordinator state for resume support

| Method | Signature | Summary |
|---|---|---|
| `to_dict` | `def to_dict(self) -> Dict[str, Any]` |  |
| `from_dict` | `def from_dict(cls, data: Dict[str, Any]) -> 'AgentCoordinationState'` |  |

### `AthenaAgentEngine` (line 240)

Athena-style agent orchestration for vulnerability scanning Delegates vulnerability families to specialist agents, each guided by Athena skill markdown. Manages budget, compaction, recovery, and resume

| Method | Signature | Summary |
|---|---|---|
| `save_state` | `def save_state(self) -> None` |  |
| `load_state` | `def load_state(self, scan_id: str) -> bool` |  |
| `run_scan` | `async def run_scan(self, target: str, urls: List[str], vuln_families: List[str], waf_info: Optional[Dict[str, Any]]=None, technologies: Optional[List[Dict[str, Any]]]=None, max_concurrent: int=3) -> Dict[str, Any]` | Run Athena-style agent scanning across vulnerability families Each family gets a specialist agent guided by Athena skills. Agents run concurrently (bounded by max_concurrent) and report assessments that Athena's ... |

### `AthenaThreatModel` (line 577)

Persisted threat model per scan: save/amend/get

| Method | Signature | Summary |
|---|---|---|
| `save` | `def save(self, scan_id: str, model: Dict[str, Any]) -> None` |  |
| `get` | `def get(self, scan_id: str) -> Optional[Dict[str, Any]]` |  |
| `amend` | `def amend(self, scan_id: str, changes: Dict[str, Any]) -> Optional[Dict[str, Any]]` |  |

### `AthenaAgentAdapter` (line 624)

Adapter that plugs Athena agent scanning into Athena's run_vuln_scan flow Call from athena.py run_vuln_scan after deterministic scanning, or as a standalone phase when --agents is set

| Method | Signature | Summary |
|---|---|---|
| `run` | `async def run(self, target: str, urls: List[str], vuln_families: List[str], waf_info: Optional[Dict[str, Any]]=None, technologies: Optional[List[Dict[str, Any]]]=None, scan_id: Optional[str]=None) -> Dict[str, Any]` |  |
