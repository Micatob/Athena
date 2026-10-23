<!-- GENERATED FILE - DO NOT EDIT BY HAND.
     Regenerate: python scripts/gen_module_docs.py
     Verify:     python scripts/gen_module_docs.py --check -->

# `tests/test_findings.py`

> tests/test_findings.py – Findings lifecycle, evidence, secret redaction Covers: * finding lifecycle transitions (valid + invalid) * confirmation requires validated evidence * dedup keys and registry persistence * ...

| Stat | Value |
|---|---|
| Source | `tests/test_findings.py` |
| Lines | 319 (274 non-blank) |
| SHA-256 | `63ef45ac86478a73681b9f201f5f16147b8d3d27c10f09a27023df87a7c9b606` |
| Classes | 5 |
| Module functions | 0 |
| Public methods | 32 |

## Athena-internal imports

- `modules.findings`

## Classes

### `TestFindingLifecycle` (line 37)

| Method | Signature | Summary |
|---|---|---|
| `test_initial_state` | `def test_initial_state(self)` |  |
| `test_discovered_to_triaged` | `def test_discovered_to_triaged(self)` |  |
| `test_invalid_transition_rejected` | `def test_invalid_transition_rejected(self)` |  |
| `test_duplicate_marked` | `def test_duplicate_marked(self)` |  |
| `test_full_chain` | `def test_full_chain(self)` |  |
| `test_confirm_requires_evidence` | `def test_confirm_requires_evidence(self)` |  |
| `test_confirm_with_validated_evidence` | `def test_confirm_with_validated_evidence(self)` |  |
| `test_timeline_records_transition` | `def test_timeline_records_transition(self)` |  |
| `test_severity_normalization` | `def test_severity_normalization(self)` |  |
| `test_dedup_key` | `def test_dedup_key(self)` |  |

### `TestFindingRegistry` (line 104)

| Method | Signature | Summary |
|---|---|---|
| `test_add_and_get` | `def test_add_and_get(self, tmp_path)` |  |
| `test_dedup_no_duplicate_objects` | `def test_dedup_no_duplicate_objects(self, tmp_path)` |  |
| `test_persisted_across_instances` | `def test_persisted_across_instances(self, tmp_path)` |  |
| `test_invalid_state_transition_rejected` | `def test_invalid_state_transition_rejected(self, tmp_path)` |  |

### `TestEvidence` (line 135)

| Method | Signature | Summary |
|---|---|---|
| `test_evidence_sha256_of_artifact` | `def test_evidence_sha256_of_artifact(self, tmp_path)` |  |
| `test_artifact_written_and_verified` | `def test_artifact_written_and_verified(self, tmp_path)` |  |
| `test_verify_detects_tampering` | `def test_verify_detects_tampering(self, tmp_path)` |  |
| `test_encrypted_artifact_roundtrip` | `def test_encrypted_artifact_roundtrip(self, tmp_path)` |  |
| `test_encrypted_artifact_requires_key` | `def test_encrypted_artifact_requires_key(self, tmp_path)` |  |
| `test_encryption_env_autogenerates_key` | `def test_encryption_env_autogenerates_key(self, tmp_path, monkeypatch)` |  |
| `test_evidence_hash_without_artifact` | `def test_evidence_hash_without_artifact(self)` |  |
| `test_evidence_list_filters` | `def test_evidence_list_filters(self, tmp_path)` |  |

### `TestSecretRedaction` (line 233)

| Method | Signature | Summary |
|---|---|---|
| `test_secret_detected` | `def test_secret_detected(self, name, text, expected_kind)` |  |
| `test_secret_value_never_survives_redaction` | `def test_secret_value_never_survives_redaction(self, name, text, expected_kind)` |  |
| `test_redact_dict_recurses` | `def test_redact_dict_recurses(self)` |  |
| `test_redact_does_not_touch_plain_text` | `def test_redact_does_not_touch_plain_text(self)` |  |
| `test_detect_returns_metadata_only` | `def test_detect_returns_metadata_only(self)` |  |

### `TestCredentialMeta` (line 285)

| Method | Signature | Summary |
|---|---|---|
| `test_discovered_by_default` | `def test_discovered_by_default(self)` |  |
| `test_mark_validated` | `def test_mark_validated(self)` |  |
| `test_to_dict_contains_no_value` | `def test_to_dict_contains_no_value(self)` |  |
| `test_event_marker_in_to_dict` | `def test_event_marker_in_to_dict(self)` |  |
| `test_to_metadata_prefers_marker_not_value` | `def test_to_metadata_prefers_marker_not_value(self)` |  |
