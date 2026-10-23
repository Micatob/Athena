<!-- GENERATED FILE - DO NOT EDIT BY HAND.
     Regenerate: python scripts/gen_module_docs.py
     Verify:     python scripts/gen_module_docs.py --check -->

# `tests/test_lateral_assessment.py`

> tests/test_lateral_assessment.py – Controlled lateral-assessment state model Covers: * DISCOVERED → IN_SCOPE advance when a scope rule matches * out-of-scope candidates stay DISCOVERED with the denial recorded * ...

| Stat | Value |
|---|---|
| Source | `tests/test_lateral_assessment.py` |
| Lines | 204 (173 non-blank) |
| SHA-256 | `a9030436fb6f0932237ee379d730d031fab811239fd8221e23719202867beb7a` |
| Classes | 5 |
| Module functions | 1 |
| Public methods | 18 |

## Athena-internal imports

- `modules.engagement`
- `modules.findings`
- `modules.lateral_assessment`

## Classes

### `TestDiscoveryAndScope` (line 42)

| Method | Signature | Summary |
|---|---|---|
| `test_consider_in_scope_target_advances` | `def test_consider_in_scope_target_advances(self, engagement)` |  |
| `test_consider_out_of_scope_stays_discovered` | `def test_consider_out_of_scope_stays_discovered(self, engagement)` |  |
| `test_consider_without_engagement_denied` | `def test_consider_without_engagement_denied(self)` |  |

### `TestReachability` (line 61)

| Method | Signature | Summary |
|---|---|---|
| `test_reachable_does_not_advance_state` | `def test_reachable_does_not_advance_state(self, engagement)` |  |
| `test_assessable_requires_reachability` | `def test_assessable_requires_reachability(self, engagement)` |  |
| `test_out_of_scope_never_assessable_even_if_reachable` | `def test_out_of_scope_never_assessable_even_if_reachable(self, engagement)` |  |
| `test_assessable_when_scope_and_reachability` | `def test_assessable_when_scope_and_reachability(self, engagement)` |  |

### `TestAuthorization` (line 89)

| Method | Signature | Summary |
|---|---|---|
| `test_authorization_requires_operator` | `def test_authorization_requires_operator(self, engagement)` |  |
| `test_authorization_from_assessable` | `def test_authorization_from_assessable(self, engagement)` |  |
| `test_authorization_without_assessable_rejected` | `def test_authorization_without_assessable_rejected(self, engagement)` |  |
| `test_reachable_never_equals_authorized` | `def test_reachable_never_equals_authorized(self, engagement)` |  |

### `TestValidation` (line 120)

| Method | Signature | Summary |
|---|---|---|
| `test_validate_requires_confirmed_evidence` | `def test_validate_requires_confirmed_evidence(self, engagement)` |  |
| `test_validate_with_confirmed_evidence` | `def test_validate_with_confirmed_evidence(self, engagement)` |  |
| `test_validate_without_authorization_rejected` | `def test_validate_without_authorization_rejected(self, engagement)` |  |

### `TestTransitionsAndSerialization` (line 155)

| Method | Signature | Summary |
|---|---|---|
| `test_invalid_transition_rejected` | `def test_invalid_transition_rejected(self, engagement)` |  |
| `test_every_transition_recorded` | `def test_every_transition_recorded(self, engagement)` |  |
| `test_serialization_roundtrip` | `def test_serialization_roundtrip(self, engagement)` |  |
| `test_summary_counts` | `def test_summary_counts(self, engagement)` |  |

## Module functions

| Function | Signature | Summary |
|---|---|---|
| `engagement` | `def engagement() -> Engagement` |  |
