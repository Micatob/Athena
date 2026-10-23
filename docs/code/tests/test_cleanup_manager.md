<!-- GENERATED FILE - DO NOT EDIT BY HAND.
     Regenerate: python scripts/gen_module_docs.py
     Verify:     python scripts/gen_module_docs.py --check -->

# `tests/test_cleanup_manager.py`

> tests/test_cleanup_manager.py – Verified Cleanup Manager Covers: * registration + audit events * verified removal of files and directories * never-created artifacts reported as not_found (still "verified" overall) * ...

| Stat | Value |
|---|---|
| Source | `tests/test_cleanup_manager.py` |
| Lines | 141 (111 non-blank) |
| SHA-256 | `5bdf8a7673f2f02c7336f7c84ee737f0ba62f384b8d9fde557439d41830047ae` |
| Classes | 3 |
| Module functions | 1 |
| Public methods | 12 |

## Athena-internal imports

- `modules.cleanup_manager`

## Classes

### `TestRegistration` (line 31)

| Method | Signature | Summary |
|---|---|---|
| `test_register_tracks_artifact` | `def test_register_tracks_artifact(self, manager, tmp_path)` |  |
| `test_register_normalizes_paths` | `def test_register_normalizes_paths(self, manager, tmp_path)` |  |
| `test_register_audits` | `def test_register_audits(self, tmp_path)` |  |

### `TestCleanup` (line 53)

| Method | Signature | Summary |
|---|---|---|
| `test_verified_file_removal` | `def test_verified_file_removal(self, manager, tmp_path)` |  |
| `test_verified_directory_removal` | `def test_verified_directory_removal(self, manager, tmp_path)` |  |
| `test_never_created_reported_not_found` | `def test_never_created_reported_not_found(self, manager, tmp_path)` |  |
| `test_failure_is_isolated` | `def test_failure_is_isolated(self, manager, tmp_path)` |  |
| `test_failures_only_retries_present_only` | `def test_failures_only_retries_present_only(self, manager, tmp_path)` |  |
| `test_scrub_zero_fills_before_removal` | `def test_scrub_zero_fills_before_removal(self, manager, tmp_path)` |  |
| `test_report_remaining` | `def test_report_remaining(self, manager, tmp_path)` |  |

### `TestVerification` (line 134)

| Method | Signature | Summary |
|---|---|---|
| `test_is_verified_absent` | `def test_is_verified_absent(self, manager, tmp_path)` |  |
| `test_is_verified_present` | `def test_is_verified_present(self, manager, tmp_path)` |  |

## Module functions

| Function | Signature | Summary |
|---|---|---|
| `manager` | `def manager() -> CleanupManager` |  |
