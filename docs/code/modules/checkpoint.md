<!-- GENERATED FILE - DO NOT EDIT BY HAND.
     Regenerate: python scripts/gen_module_docs.py
     Verify:     python scripts/gen_module_docs.py --check -->

# `modules/checkpoint.py`

> Crash-resilient pipeline checkpoints A 45-minute scan must survive Ctrl+C, a dead laptop battery, or a traceback in a late stage: every pipeline stage persists its result the moment it finishes, and a resumed run ...

| Stat | Value |
|---|---|
| Source | `modules/checkpoint.py` |
| Lines | 260 (194 non-blank) |
| SHA-256 | `5cd4b97de4ff2e85042582d792537050c3067557339f830b67e0f493706706d3` |
| Classes | 1 |
| Module functions | 2 |
| Public methods | 12 |

## Classes

### `CheckpointManager` (line 88)

Per-target stage checkpoint store

| Method | Signature | Summary |
|---|---|---|
| `touch` | `def touch(self, extra: Optional[Dict[str, Any]]=None) -> None` | Refresh the timestamp (and optional metadata) without new data Called on SIGINT so the checkpoint records exactly how far the interrupted run got |
| `is_stale` | `def is_stale(self) -> bool` | True when the checkpoint is missing, unreadable, or too old |
| `completed_stages` | `def completed_stages(self) -> List[str]` |  |
| `has` | `def has(self, stage: str) -> bool` | True when ``stage`` has a saved, loadable payload |
| `save_stage` | `def save_stage(self, stage: str, payload: Any, meta: Optional[Dict[str, Any]]=None) -> str` | Persist ``payload`` for ``stage`` and mark it complete |
| `load_stage` | `def load_stage(self, stage: str) -> Any` | Return the saved payload, or ``None`` when absent/unreadable |
| `drop_stage` | `def drop_stage(self, stage: str) -> None` |  |
| `save_progress` | `def save_progress(self, payload: Dict[str, Any]) -> str` | Persist mid-stage progress (vuln URL list). Not a completion |
| `load_progress` | `def load_progress(self) -> Optional[Dict[str, Any]]` |  |
| `clear_progress` | `def clear_progress(self) -> None` |  |
| `clear` | `def clear(self) -> None` | Delete the whole checkpoint (``--restart``) |
| `summary` | `def summary(self) -> Dict[str, Any]` |  |

## Module functions

| Function | Signature | Summary |
|---|---|---|
| `default_base_dir` | `def default_base_dir() -> str` | Base directory for all checkpoints (``~/.athena/checkpoints``) |
| `target_key` | `def target_key(target: str) -> str` | Stable, filesystem-safe directory name for ``target`` |
