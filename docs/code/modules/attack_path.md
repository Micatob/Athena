<!-- GENERATED FILE - DO NOT EDIT BY HAND.
     Regenerate: python scripts/gen_module_docs.py
     Verify:     python scripts/gen_module_docs.py --check -->

# `modules/attack_path.py`

> Athena Attack-Path Engine A deterministic relationship graph connecting users, hosts, services, applications, networks, credentials, vulnerabilities, security boundaries and access sessions

| Stat | Value |
|---|---|
| Source | `modules/attack_path.py` |
| Lines | 422 (337 non-blank) |
| SHA-256 | `36357de5864bd016bfe59cf4ca1e0d5aa5275803bc27026151039b7801291eb3` |
| Classes | 6 |
| Module functions | 2 |
| Public methods | 17 |

## Classes

### `PathState` (line 34)

**Bases:** `Enum`

### `NodeType` (line 41)

**Bases:** `Enum`

### `EdgeRelation` (line 53)

**Bases:** `Enum`

### `PathNode` (line 73)

| Method | Signature | Summary |
|---|---|---|
| `to_dict` | `def to_dict(self) -> Dict[str, Any]` |  |
| `from_dict` | `def from_dict(cls, data: Dict[str, Any]) -> 'PathNode'` |  |

### `PathEdge` (line 104)

| Method | Signature | Summary |
|---|---|---|
| `to_dict` | `def to_dict(self) -> Dict[str, Any]` |  |
| `from_dict` | `def from_dict(cls, data: Dict[str, Any]) -> 'PathEdge'` |  |

### `AttackGraph` (line 137)

Directed relationship graph with state-labeled nodes and edges

| Method | Signature | Summary |
|---|---|---|
| `add_node` | `def add_node(self, node: PathNode) -> PathNode` | Upsert a node by id |
| `get_node` | `def get_node(self, node_id: str) -> Optional[PathNode]` |  |
| `add_edge` | `def add_edge(self, edge: PathEdge) -> bool` | Add an edge; both endpoints must exist (fail-closed) |
| `upsert_edge` | `def upsert_edge(self, source_id: str, target_id: str, relation: EdgeRelation, state: PathState=PathState.UNKNOWN, data: Optional[Dict[str, Any]]=None, source: str='') -> Optional[PathEdge]` | Add an edge unless an equivalent one already exists |
| `neighbors` | `def neighbors(self, node_id: str) -> List[PathNode]` |  |
| `find_paths` | `def find_paths(self, start_id: str, end_id: str, max_depth: int=10) -> List[List[PathNode]]` | BFS from ``start_id`` to ``end_id``; returns node sequences |
| `reachable` | `def reachable(self, start_id: str) -> List[PathNode]` | All nodes reachable from ``start_id`` (BFS) |
| `confirmed_paths` | `def confirmed_paths(self, start_id: str) -> List[PathNode]` | Reachable nodes connected exclusively by CONFIRMED edges |
| `impact_summary` | `def impact_summary(self) -> Dict[str, Any]` | High-level impact view: per-node confirmed reachability |
| `to_dict` | `def to_dict(self) -> Dict[str, Any]` |  |
| `to_json` | `def to_json(self, path: str) -> None` |  |
| `from_dict` | `def from_dict(cls, data: Dict[str, Any]) -> 'AttackGraph'` |  |
| `load` | `def load(cls, path: str) -> 'AttackGraph'` |  |

## Module functions

| Function | Signature | Summary |
|---|---|---|
| `build_graph` | `def build_graph(engagement_id: str, findings: List[Dict[str, Any]], sessions: Optional[List[Dict[str, Any]]]=None, networks: Optional[List[Dict[str, Any]]]=None) -> AttackGraph` | Deterministically materialize an attack graph from Athena records ``findings`` – list of finding dicts (Finding.to_dict() or raw scanner findings with type/severity/url) ``sessions`` – list of session dicts with ... |
| `normalize_impact` | `def normalize_impact(severity: str) -> int` |  |
