<!-- GENERATED FILE - DO NOT EDIT BY HAND.
     Regenerate: python scripts/gen_module_docs.py
     Verify:     python scripts/gen_module_docs.py --check -->

# `modules/graph_lite.py`

> Athena - Lightweight Attack Graph (Athena native, SQLite) SQLite-backed MERGE graph: duplicate writes update, never duplicate. Tenant key = engagement_id. Single source of truth for recon findings.

| Stat | Value |
|---|---|
| Source | `modules/graph_lite.py` |
| Lines | 210 (181 non-blank) |
| SHA-256 | `95d994877d8a94c7e577812a5ebdb567aed7e16990576c3d5dc102ea8f624087` |
| Classes | 1 |
| Module functions | 0 |
| Public methods | 8 |

## Classes

### `GraphLite` (line 56)

Thread-safe SQLite MERGE graph.

| Method | Signature | Summary |
|---|---|---|
| `add_node` | `def add_node(self, kind: str, key: str, data: Optional[Dict[str, Any]]=None) -> Dict[str, Any]` |  |
| `add_edge` | `def add_edge(self, src_kind: str, src_key: str, rel: str, dst_kind: str, dst_key: str, data: Optional[Dict[str, Any]]=None) -> Dict[str, Any]` |  |
| `query` | `def query(self, kind: str='', limit: int=200) -> List[Dict[str, Any]]` |  |
| `neighbors` | `def neighbors(self, kind: str, key: str, limit: int=200) -> List[Dict[str, Any]]` |  |
| `stats` | `def stats(self) -> Dict[str, Any]` |  |
| `to_json` | `def to_json(self) -> Dict[str, Any]` |  |
| `ingest_discovery` | `def ingest_discovery(self, discovery: Dict[str, Any], target: str='') -> Dict[str, Any]` | Fold a discovery.py result dict into the graph. Never raises. |
| `close` | `def close(self) -> None` |  |
