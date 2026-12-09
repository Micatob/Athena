<!-- GENERATED FILE - DO NOT EDIT BY HAND.
     Regenerate: python scripts/gen_module_docs.py
     Verify:     python scripts/gen_module_docs.py --check -->

# `tests/test_cli_authorization.py`

> tests/test_cli_authorization.py – Sprint 02: CLI Authorization Enforcement Focused tests for the OperationGate integration into the normal CLI scan execution path (`_cli_denied_targets` + the `main()` pre-scan gate).

| Stat | Value |
|---|---|
| Source | `tests/test_cli_authorization.py` |
| Lines | 121 (92 non-blank) |
| SHA-256 | `18b490ecc553dc2b84a6576ebc7aa51fcf7d62b37a12330ba69dc73afa561a34` |
| Classes | 2 |
| Module functions | 1 |
| Public methods | 7 |

## Athena-internal imports

- `athena`
- `modules`
- `modules.engagement`

## Classes

### `TestCliAuthorization` (line 61)

| Method | Signature | Summary |
|---|---|---|
| `test_authorized_in_scope_cli_scan_allowed` | `def test_authorized_in_scope_cli_scan_allowed(self, engagement_store, monkeypatch)` |  |
| `test_out_of_scope_cli_scan_denied` | `def test_out_of_scope_cli_scan_denied(self, engagement_store, monkeypatch)` |  |
| `test_missing_engagement_denied` | `def test_missing_engagement_denied(self, monkeypatch)` |  |
| `test_expired_engagement_denied` | `def test_expired_engagement_denied(self, engagement_store, monkeypatch)` |  |
| `test_disallowed_technique_denied` | `def test_disallowed_technique_denied(self, engagement_store, monkeypatch)` |  |

### `TestCliConfirmation` (line 107)

| Method | Signature | Summary |
|---|---|---|
| `test_missing_confirmation_denied` | `def test_missing_confirmation_denied(self)` |  |
| `test_confirmation_granted_allowed` | `def test_confirmation_granted_allowed(self)` |  |

## Module functions

| Function | Signature | Summary |
|---|---|---|
| `engagement_store` | `def engagement_store(monkeypatch, tmp_path)` | Redirect the file-backed EngagementStore to an isolated temp file. |
