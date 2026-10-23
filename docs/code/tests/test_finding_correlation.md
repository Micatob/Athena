<!-- GENERATED FILE - DO NOT EDIT BY HAND.
     Regenerate: python scripts/gen_module_docs.py
     Verify:     python scripts/gen_module_docs.py --check -->

# `tests/test_finding_correlation.py`

> tests/test_finding_correlation.py – Finding Correlation Module Tests Covers: * Deduplication logic * Relationship detection * Causal relationship detection * Impact aggregation * Filtering by severity/asset/module

| Stat | Value |
|---|---|
| Source | `tests/test_finding_correlation.py` |
| Lines | 256 (218 non-blank) |
| SHA-256 | `b7e5bd7b7e4ebcbeab612e1b8b4bde112a4bb3cad6926b0bceb91305fbbe0c10` |
| Classes | 6 |
| Module functions | 2 |
| Public methods | 18 |

## Athena-internal imports

- `modules.finding_correlation`

## Classes

### `TestDeduplication` (line 80)

| Method | Signature | Summary |
|---|---|---|
| `test_removes_exact_duplicates` | `def test_removes_exact_duplicates(self, correlator, sample_findings)` |  |
| `test_preserves_unique_findings` | `def test_preserves_unique_findings(self, correlator, sample_findings)` |  |
| `test_dedup_groups_contain_ids` | `def test_dedup_groups_contain_ids(self, correlator, sample_findings)` |  |
| `test_empty_findings` | `def test_empty_findings(self, correlator)` |  |

### `TestRelationshipDetection` (line 105)

| Method | Signature | Summary |
|---|---|---|
| `test_finds_related_findings` | `def test_finds_related_findings(self, correlator, sample_findings)` |  |
| `test_finds_duplicate_relationship` | `def test_finds_duplicate_relationship(self, correlator, sample_findings)` |  |
| `test_relationship_to_dict` | `def test_relationship_to_dict(self)` |  |

### `TestCausalRelationships` (line 137)

| Method | Signature | Summary |
|---|---|---|
| `test_readable_shadow_causes_credential_theft` | `def test_readable_shadow_causes_credential_theft(self, correlator)` |  |
| `test_docker_socket_causes_privesc` | `def test_docker_socket_causes_privesc(self, correlator)` |  |

### `TestImpactAggregation` (line 187)

| Method | Signature | Summary |
|---|---|---|
| `test_critical_aggregate` | `def test_critical_aggregate(self, correlator)` |  |
| `test_high_aggregate` | `def test_high_aggregate(self, correlator)` |  |
| `test_medium_aggregate` | `def test_medium_aggregate(self, correlator)` |  |
| `test_no_findings` | `def test_no_findings(self, correlator)` |  |
| `test_unique_assets_count` | `def test_unique_assets_count(self, correlator)` |  |

### `TestFiltering` (line 230)

| Method | Signature | Summary |
|---|---|---|
| `test_filter_by_severity` | `def test_filter_by_severity(self, correlator, sample_findings)` |  |
| `test_filter_by_asset` | `def test_filter_by_asset(self, correlator, sample_findings)` |  |
| `test_filter_by_module` | `def test_filter_by_module(self, correlator, sample_findings)` |  |

### `TestEngagementFilter` (line 248)

| Method | Signature | Summary |
|---|---|---|
| `test_filter_by_engagement` | `def test_filter_by_engagement(self, correlator)` |  |

## Module functions

| Function | Signature | Summary |
|---|---|---|
| `correlator` | `def correlator()` |  |
| `sample_findings` | `def sample_findings()` |  |
