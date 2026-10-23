<!-- GENERATED FILE - DO NOT EDIT BY HAND.
     Regenerate: python scripts/gen_module_docs.py
     Verify:     python scripts/gen_module_docs.py --check -->

# `tests/test_omega_fusion.py`

> Athena recon-pack fusion - no-degradation + power tests.

| Stat | Value |
|---|---|
| Source | `tests/test_omega_fusion.py` |
| Lines | 114 (92 non-blank) |
| SHA-256 | `b233e40c1433203d314207c11da974d6960a345e70651a31607028be3890f334` |
| Classes | 6 |
| Module functions | 0 |
| Public methods | 13 |

## Athena-internal imports

- `modules.engagement`
- `modules.graph_lite`
- `modules.hard_guardrail`
- `modules.operation_control`
- `modules.recon_orchestrator`
- `modules.serialized_scan`
- `modules.settings_registry`
- `modules.supply_chain_recon`
- `modules.tls_scan`

## Classes

### `TestGraphLite` (line 20)

| Method | Signature | Summary |
|---|---|---|
| `test_merge_not_duplicate` | `def test_merge_not_duplicate(self)` |  |
| `test_ingest_discovery` | `def test_ingest_discovery(self)` |  |

### `TestRegistry` (line 39)

| Method | Signature | Summary |
|---|---|---|
| `test_bounds_and_stealth_cap` | `def test_bounds_and_stealth_cap(self)` |  |

### `TestGuardrail` (line 47)

| Method | Signature | Summary |
|---|---|---|
| `test_hard_blocked` | `def test_hard_blocked(self)` |  |
| `test_roe_exclusion_wins` | `def test_roe_exclusion_wins(self)` |  |

### `TestGateExtension` (line 64)

| Method | Signature | Summary |
|---|---|---|
| `test_old_behaviour_preserved` | `def test_old_behaviour_preserved(self)` |  |
| `test_hard_guardrail_denies_even_in_scope` | `def test_hard_guardrail_denies_even_in_scope(self)` |  |
| `test_tool_confirmation` | `def test_tool_confirmation(self)` |  |

### `TestPassiveScans` (line 87)

| Method | Signature | Summary |
|---|---|---|
| `test_serialized_never_deserializes` | `def test_serialized_never_deserializes(self)` |  |
| `test_supply_chain_offline` | `def test_supply_chain_offline(self)` |  |
| `test_tls_never_raises` | `def test_tls_never_raises(self)` |  |

### `TestOrchestrator` (line 104)

| Method | Signature | Summary |
|---|---|---|
| `test_omega_blocked_target` | `def test_omega_blocked_target(self)` |  |
| `test_omega_empty_never_raises` | `def test_omega_empty_never_raises(self)` |  |
