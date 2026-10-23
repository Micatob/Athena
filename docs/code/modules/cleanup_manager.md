<!-- GENERATED FILE - DO NOT EDIT BY HAND.
     Regenerate: python scripts/gen_module_docs.py
     Verify:     python scripts/gen_module_docs.py --check -->

# `modules/cleanup_manager.py`

> Athena Verified Cleanup Manager Tracks temporary artifacts created during an Athena run and removes them afterwards with *verification*: removal is only reported as ``verified`` when a follow-up check confirms the ...

| Stat | Value |
|---|---|
| Source | `modules/cleanup_manager.py` |
| Lines | 194 (154 non-blank) |
| SHA-256 | `ab322466dd137fbd213a9e86c94328300f6bd457ce57198fa35e9978e43c4e7b` |
| Classes | 3 |
| Module functions | 0 |
| Public methods | 5 |

## Classes

### `ArtifactRecord` (line 27)

### `CleanupResult` (line 37)

Structured outcome of one artifact removal attempt

| Method | Signature | Summary |
|---|---|---|
| `to_dict` | `def to_dict(self) -> Dict[str, str]` |  |

### `CleanupManager` (line 49)

| Method | Signature | Summary |
|---|---|---|
| `register` | `def register(self, path: str, kind: str='file', scrub: bool=False) -> None` | Register a temporary artifact for later verified removal Raises: ValueError: when ``path`` is empty or whitespace-only |
| `registered` *(property)* | `def registered(self) -> List[str]` |  |
| `cleanup` | `def cleanup(self, failures_only: bool=False) -> Dict[str, object]` | Remove all registered artifacts; never raises Returns a structured report: |
| `is_verified` | `def is_verified(self, path: str) -> bool` | True when an artifact is absent (verified removed or never made) |
