<!-- GENERATED FILE - DO NOT EDIT BY HAND.
     Regenerate: python scripts/gen_module_docs.py
     Verify:     python scripts/gen_module_docs.py --check -->

# `modules/finding_correlation.py`

> Athena Finding Correlation Module Cross-module finding correlation, deduplication, and relationship mapping

| Stat | Value |
|---|---|
| Source | `modules/finding_correlation.py` |
| Lines | 401 (295 non-blank) |
| SHA-256 | `75563aae8b6f3a3bf625e26cf3b8a7d137900a6c2f57d1ed85a900dfc0a51990` |
| Classes | 5 |
| Module functions | 1 |
| Public methods | 7 |

## Classes

### `CorrelationType` (line 28)

**Bases:** `Enum`

Types of correlation between findings

### `ImpactLevel` (line 36)

**Bases:** `Enum`

Impact levels for aggregated findings

### `FindingRelationship` (line 46)

A relationship between two findings

| Method | Signature | Summary |
|---|---|---|
| `to_dict` | `def to_dict(self) -> Dict[str, Any]` |  |

### `CorrelationResult` (line 67)

Result of a correlation operation

| Method | Signature | Summary |
|---|---|---|
| `to_dict` | `def to_dict(self) -> Dict[str, Any]` |  |

### `FindingCorrelator` (line 91)

Cross-module finding correlation engine Provides deterministic correlation with optional AI enhancement

| Method | Signature | Summary |
|---|---|---|
| `correlate` | `def correlate(self, findings: List[Dict[str, Any]], engagement_id: str='') -> CorrelationResult` | Perform deterministic correlation on findings Args: findings: List of finding dictionaries engagement_id: Optional engagement ID for filtering Returns: CorrelationResult with deduplication and relationship info |
| `aggregate_impact` | `def aggregate_impact(self, findings: List[Dict[str, Any]]) -> Dict[str, Any]` | Aggregate impact across related findings |
| `get_findings_by_severity` | `def get_findings_by_severity(self, findings: List[Dict[str, Any]], severity: str) -> List[Dict[str, Any]]` | Filter findings by severity |
| `get_findings_by_asset` | `def get_findings_by_asset(self, findings: List[Dict[str, Any]], asset: str) -> List[Dict[str, Any]]` | Filter findings by affected asset |
| `get_findings_by_module` | `def get_findings_by_module(self, findings: List[Dict[str, Any]], module: str) -> List[Dict[str, Any]]` | Filter findings by detection module |

## Module functions

| Function | Signature | Summary |
|---|---|---|
| `create_correlator` | `def create_correlator() -> FindingCorrelator` | Create a finding correlator instance |
