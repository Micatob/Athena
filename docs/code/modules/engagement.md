<!-- GENERATED FILE - DO NOT EDIT BY HAND.
     Regenerate: python scripts/gen_module_docs.py
     Verify:     python scripts/gen_module_docs.py --check -->

# `modules/engagement.py`

> Athena Engagement & Scope Engine A fail-closed engagement abstraction for authorized security assessments

| Stat | Value |
|---|---|
| Source | `modules/engagement.py` |
| Lines | 648 (498 non-blank) |
| SHA-256 | `768fa484dd9c482dfcbc3080ff09a5e682ee16c16b13a91d09a0a11625778aa3` |
| Classes | 7 |
| Module functions | 3 |
| Public methods | 22 |

## Classes

### `Technique` (line 36)

**Bases:** `Enum`

Categories of assessment technique Athena modules may request ``can_use`` enforces the engagement's allow/deny list; nothing else

### `ScopeDecision` (line 91)

**Bases:** `Enum`

Outcome of a target scope check

### `ScopeCheck` (line 101)

Result of evaluating one target against one engagement's scope

| Method | Signature | Summary |
|---|---|---|
| `allowed` *(property)* | `def allowed(self) -> bool` |  |
| `to_dict` | `def to_dict(self) -> Dict[str, Any]` |  |

### `OperatorIdentity` (line 205)

Structured identity of the human operator running the engagement

| Method | Signature | Summary |
|---|---|---|
| `to_dict` | `def to_dict(self) -> Dict[str, Any]` |  |
| `from_dict` | `def from_dict(cls, data: Optional[Dict[str, Any]]) -> 'OperatorIdentity'` |  |

### `AuthorizationMetadata` (line 237)

Provenance for the written authorization of the engagement

| Method | Signature | Summary |
|---|---|---|
| `to_dict` | `def to_dict(self) -> Dict[str, Any]` |  |
| `from_dict` | `def from_dict(cls, data: Optional[Dict[str, Any]]) -> 'AuthorizationMetadata'` |  |

### `Engagement` (line 281)

Authorization and scope definition for one assessment engagement

| Method | Signature | Summary |
|---|---|---|
| `validate` | `def validate(self) -> List[str]` | Return a list of configuration errors (empty when valid) |
| `is_expired` *(property)* | `def is_expired(self) -> bool` |  |
| `check_target` | `def check_target(self, target: str) -> ScopeCheck` | Evaluate one target; exclusions win; unknown scope is denied |
| `can_use` | `def can_use(self, technique: str, target: str='') -> ScopeCheck` | Combine scope and technique authorization into one gate Returns ``ScopeCheck`` with decision ``ALLOWED`` only when both the technique is permitted for this engagement AND (if a target was supplied) the target is in scope |
| `requires_confirmation` | `def requires_confirmation(self, technique: str) -> bool` |  |
| `to_dict` | `def to_dict(self) -> Dict[str, Any]` |  |
| `from_dict` | `def from_dict(cls, data: Dict[str, Any]) -> 'Engagement'` |  |

### `EngagementStore` (line 512)

File-backed engagement registry (JSON, matching Athena's storage) The default file is ``engagements.json`` in the project root, mirroring the existing ``sessions.json`` pattern

| Method | Signature | Summary |
|---|---|---|
| `load` | `def load(self) -> int` |  |
| `save` | `def save(self) -> None` |  |
| `add` | `def add(self, engagement: Engagement) -> Engagement` |  |
| `get` | `def get(self, engagement_id: str) -> Optional[Engagement]` |  |
| `list` | `def list(self, active_only: bool=False) -> List[Engagement]` |  |
| `remove` | `def remove(self, engagement_id: str) -> bool` |  |
| `update` | `def update(self, engagement: Engagement) -> None` |  |
| `from_dict` | `def from_dict(self, data: Dict[str, Any]) -> Engagement` |  |
| `clear` | `def clear(self) -> None` | Drop all engagements (used by tests; not persisted) |

## Module functions

| Function | Signature | Summary |
|---|---|---|
| `normalize_target` | `def normalize_target(value: str) -> Dict[str, Any]` | Normalize a target string into its structured components Returns a dict with ``kind`` (``hostname`` \| ``ip`` \| ``cidr`` \| ``url``), ``raw``, ``host``, and (for URLs) ``scheme`` / ``port`` / ``path`` |
| `load_engagement_file` | `def load_engagement_file(path: str) -> Engagement` | Load a single engagement definition from a JSON scope file |
| `ad_hoc_engagement` | `def ad_hoc_engagement(targets: List[str], operator: str='cli', technique: Optional[str]=None, **extra: Any) -> Engagement` | Build an explicit, minimal, fail-closed engagement for CLI use Only the targets passed on the command line are in scope. Required to preserve backwards compatibility with Athena's ``--post*`` flags while guaranteeing ... |
