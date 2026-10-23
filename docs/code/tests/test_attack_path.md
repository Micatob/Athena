<!-- GENERATED FILE - DO NOT EDIT BY HAND.
     Regenerate: python scripts/gen_module_docs.py
     Verify:     python scripts/gen_module_docs.py --check -->

# `tests/test_attack_path.py`

> tests/test_attack_path.py – Attack-path engine Covers: * node/edge creation, missing-endpoint rejection (fail-closed) * edge dedup / upsert * BFS path discovery and confirmed-only reachability * serialization round-trip ...

| Stat | Value |
|---|---|
| Source | `tests/test_attack_path.py` |
| Lines | 186 (157 non-blank) |
| SHA-256 | `766cd6c6c9a0c3f5929869a8f6759569fcafe8de6a4ef6c76c8a16b8175da199` |
| Classes | 4 |
| Module functions | 1 |
| Public methods | 15 |

## Athena-internal imports

- `modules.attack_path`

## Classes

### `TestGraphBuilding` (line 46)

| Method | Signature | Summary |
|---|---|---|
| `test_add_edge_valid` | `def test_add_edge_valid(self, graph)` |  |
| `test_add_edge_unknown_endpoint_rejected` | `def test_add_edge_unknown_endpoint_rejected(self, graph)` |  |
| `test_upsert_dedups` | `def test_upsert_dedups(self, graph)` |  |
| `test_neighbors` | `def test_neighbors(self, graph)` |  |

### `TestPaths` (line 70)

| Method | Signature | Summary |
|---|---|---|
| `test_find_path` | `def test_find_path(self, graph)` |  |
| `test_find_path_none` | `def test_find_path_none(self, graph)` |  |
| `test_reachable` | `def test_reachable(self, graph)` |  |
| `test_confirmed_paths_exclude_inferred` | `def test_confirmed_paths_exclude_inferred(self, graph)` |  |
| `test_impact_summary_counts` | `def test_impact_summary_counts(self, graph)` |  |

### `TestSerialization` (line 108)

| Method | Signature | Summary |
|---|---|---|
| `test_round_trip` | `def test_round_trip(self, tmp_path)` |  |
| `test_to_dict_structure` | `def test_to_dict_structure(self, graph)` |  |

### `TestFactory` (line 131)

| Method | Signature | Summary |
|---|---|---|
| `test_findings_become_vuln_nodes` | `def test_findings_become_vuln_nodes(self)` |  |
| `test_sessions_become_access_paths` | `def test_sessions_become_access_paths(self)` |  |
| `test_dead_session_is_potential_not_confirmed` | `def test_dead_session_is_potential_not_confirmed(self)` |  |
| `test_network_nodes_inferred` | `def test_network_nodes_inferred(self)` |  |

## Module functions

| Function | Signature | Summary |
|---|---|---|
| `graph` | `def graph() -> AttackGraph` |  |
