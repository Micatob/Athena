<!-- GENERATED FILE - DO NOT EDIT BY HAND.
     Regenerate: python scripts/gen_module_docs.py
     Verify:     python scripts/gen_module_docs.py --check -->

# `tests/test_checkpoint.py`

> Prompt A criterion 1: checkpoint save / crash / resume units Simulates a stage crash with mock counters: a resumed run must not re-run completed stages, and its report inputs must match a no-crash baseline

| Stat | Value |
|---|---|
| Source | `tests/test_checkpoint.py` |
| Lines | 148 (106 non-blank) |
| SHA-256 | `20e641c25eed7f6df6b166bc595642219a538c06e7ae6abd11a71fdae5b33db8` |
| Classes | 2 |
| Module functions | 0 |
| Public methods | 7 |

## Athena-internal imports

- `athena`
- `modules.checkpoint`

## Classes

### `TestCheckpointManager` (line 27)

| Method | Signature | Summary |
|---|---|---|
| `test_target_key_is_stable_and_distinct` | `def test_target_key_is_stable_and_distinct(self, tmp_path)` |  |
| `test_save_and_load_stage_roundtrip` | `def test_save_and_load_stage_roundtrip(self, tmp_path)` |  |
| `test_stale_checkpoint_reports_stale` | `def test_stale_checkpoint_reports_stale(self, tmp_path)` |  |
| `test_vuln_progress_roundtrip_and_clear` | `def test_vuln_progress_roundtrip_and_clear(self, tmp_path)` |  |
| `test_missing_checkpoint_is_not_present` | `def test_missing_checkpoint_is_not_present(self, tmp_path)` |  |

### `TestCrashAndResume` (line 74)

| Method | Signature | Summary |
|---|---|---|
| `test_completed_stage_is_not_rerun` | `async def test_completed_stage_is_not_rerun(self, tmp_path)` |  |
| `test_crash_then_resume_matches_baseline` | `async def test_crash_then_resume_matches_baseline(self, tmp_path)` |  |
