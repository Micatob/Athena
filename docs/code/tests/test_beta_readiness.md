<!-- GENERATED FILE - DO NOT EDIT BY HAND.
     Regenerate: python scripts/gen_module_docs.py
     Verify:     python scripts/gen_module_docs.py --check -->

# `tests/test_beta_readiness.py`

> tests/test_beta_readiness.py — Sprint 16 final beta readiness audit.

| Stat | Value |
|---|---|
| Source | `tests/test_beta_readiness.py` |
| Lines | 269 (205 non-blank) |
| SHA-256 | `e1fcfd1a2dd1659a46cb2ef64176f1b805a67b67038228a65f237ef10f89640b` |
| Classes | 3 |
| Module functions | 1 |
| Public methods | 11 |

## Athena-internal imports

- `modules.findings`

## Classes

### `TestEvidenceInsertionValidation` (line 65)

| Method | Signature | Summary |
|---|---|---|
| `test_foreign_engagement_rejected` | `def test_foreign_engagement_rejected(self, tmp_path)` |  |
| `test_missing_engagement_rejected_when_bound` | `def test_missing_engagement_rejected_when_bound(self, tmp_path)` |  |
| `test_unbound_store_accepts_legacy_empty_engagement` | `def test_unbound_store_accepts_legacy_empty_engagement(self, tmp_path)` |  |
| `test_matching_engagement_accepted_with_integrity` | `def test_matching_engagement_accepted_with_integrity(self, tmp_path)` |  |
| `test_traversal_engagement_id_rejected` | `def test_traversal_engagement_id_rejected(self, tmp_path)` |  |
| `test_traversal_artifact_name_rejected_before_any_write` | `def test_traversal_artifact_name_rejected_before_any_write(self, tmp_path)` |  |
| `test_traversal_finding_id_rejected` | `def test_traversal_finding_id_rejected(self, tmp_path)` |  |

### `TestCheckpointRoEFingerprint` (line 128)

| Method | Signature | Summary |
|---|---|---|
| `test_rote_technique_change_refuses_resume` | `async def test_rote_technique_change_refuses_resume(self, tmp_path, vuln_lab)` |  |
| `test_authorization_ref_change_refuses_resume` | `async def test_authorization_ref_change_refuses_resume(self, tmp_path, vuln_lab)` |  |
| `test_legacy_checkpoint_without_fingerprint_rejected` | `async def test_legacy_checkpoint_without_fingerprint_rejected(self, tmp_path, vuln_lab)` |  |

### `TestMultiProcessScanStore` (line 227)

| Method | Signature | Summary |
|---|---|---|
| `test_concurrent_writers_preserve_and_isolate_records` | `def test_concurrent_writers_preserve_and_isolate_records(self, tmp_path)` |  |

## Module functions

| Function | Signature | Summary |
|---|---|---|
| `vuln_lab` | `def vuln_lab()` | Local vulnerable + secure-control lab (shared fixture handler). |
