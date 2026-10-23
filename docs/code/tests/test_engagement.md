<!-- GENERATED FILE - DO NOT EDIT BY HAND.
     Regenerate: python scripts/gen_module_docs.py
     Verify:     python scripts/gen_module_docs.py --check -->

# `tests/test_engagement.py`

> tests/test_engagement.py – Engagement & Scope Engine Covers: * fail-closed behavior (no engagement / unknown target → denied) * hostname / subdomain / IP / CIDR / URL scope matching * exclusion precedence * technique ...

| Stat | Value |
|---|---|
| Source | `tests/test_engagement.py` |
| Lines | 253 (199 non-blank) |
| SHA-256 | `081ce21c1e15b676ca725cb4d9b485c8b77e9a4522072bc26084f4232a126d84` |
| Classes | 6 |
| Module functions | 1 |
| Public methods | 38 |

## Athena-internal imports

- `modules.engagement`

## Classes

### `TestNormalization` (line 47)

| Method | Signature | Summary |
|---|---|---|
| `test_hostname` | `def test_hostname(self)` |  |
| `test_ip` | `def test_ip(self)` |  |
| `test_cidr` | `def test_cidr(self)` |  |
| `test_url` | `def test_url(self)` |  |
| `test_garbage` | `def test_garbage(self)` |  |

### `TestScopeEnforcement` (line 68)

| Method | Signature | Summary |
|---|---|---|
| `test_in_scope_hostname` | `def test_in_scope_hostname(self, engagement)` |  |
| `test_out_of_scope_hostname` | `def test_out_of_scope_hostname(self, engagement)` |  |
| `test_subdomain_in_scope_when_enabled` | `def test_subdomain_in_scope_when_enabled(self, engagement)` |  |
| `test_subdomain_not_in_scope_when_disabled` | `def test_subdomain_not_in_scope_when_disabled(self)` |  |
| `test_cidr_cover` | `def test_cidr_cover(self, engagement)` |  |
| `test_ip_outside_cidr` | `def test_ip_outside_cidr(self, engagement)` |  |
| `test_exclusion_wins` | `def test_exclusion_wins(self, engagement)` |  |
| `test_exclusion_wins_over_domain` | `def test_exclusion_wins_over_domain(self, engagement)` |  |
| `test_url_in_scope` | `def test_url_in_scope(self, engagement)` |  |
| `test_unknown_url_out_of_scope` | `def test_unknown_url_out_of_scope(self, engagement)` |  |
| `test_unparseable_target_denied` | `def test_unparseable_target_denied(self, engagement)` |  |

### `TestFailClosed` (line 112)

| Method | Signature | Summary |
|---|---|---|
| `test_no_engagement_denies_target` | `def test_no_engagement_denies_target(self)` |  |
| `test_ad_hoc_restricted_to_listed_targets` | `def test_ad_hoc_restricted_to_listed_targets(self)` |  |
| `test_empty_targets_engagement_invalid` | `def test_empty_targets_engagement_invalid(self)` |  |

### `TestTechniqueGating` (line 132)

| Method | Signature | Summary |
|---|---|---|
| `test_allowed_technique` | `def test_allowed_technique(self, engagement)` |  |
| `test_restricted_technique_denied` | `def test_restricted_technique_denied(self)` |  |
| `test_restricted_beats_allowed_list` | `def test_restricted_beats_allowed_list(self)` |  |
| `test_technique_denied_when_not_listed` | `def test_technique_denied_when_not_listed(self)` |  |
| `test_technique_allowed_without_target` | `def test_technique_allowed_without_target(self, engagement)` |  |
| `test_out_of_scope_target_denied_with_technique` | `def test_out_of_scope_target_denied_with_technique(self, engagement)` |  |
| `test_confirmation_required_techniques` | `def test_confirmation_required_techniques(self, engagement)` |  |
| `test_default_allowed_techniques_cover_assessment` | `def test_default_allowed_techniques_cover_assessment(self)` |  |

### `TestValidationAndExpiry` (line 179)

| Method | Signature | Summary |
|---|---|---|
| `test_valid_engagement_passes` | `def test_valid_engagement_passes(self, engagement)` |  |
| `test_missing_operator_invalid` | `def test_missing_operator_invalid(self)` |  |
| `test_end_before_start_invalid` | `def test_end_before_start_invalid(self)` |  |
| `test_expired_engagement` | `def test_expired_engagement(self)` |  |
| `test_future_engagement_not_expired` | `def test_future_engagement_not_expired(self)` |  |

### `TestStore` (line 204)

| Method | Signature | Summary |
|---|---|---|
| `test_round_trip` | `def test_round_trip(self, tmp_path)` |  |
| `test_add_rejects_invalid` | `def test_add_rejects_invalid(self, tmp_path)` |  |
| `test_remove` | `def test_remove(self, tmp_path)` |  |
| `test_active_filter` | `def test_active_filter(self, tmp_path)` |  |
| `test_load_engagement_file` | `def test_load_engagement_file(self, tmp_path)` |  |
| `test_load_engagement_file_invalid` | `def test_load_engagement_file_invalid(self, tmp_path)` |  |

## Module functions

| Function | Signature | Summary |
|---|---|---|
| `engagement` | `def engagement() -> Engagement` |  |
