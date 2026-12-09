<!-- GENERATED FILE - DO NOT EDIT BY HAND.
     Regenerate: python scripts/gen_module_docs.py
     Verify:     python scripts/gen_module_docs.py --check -->

# `tests/test_api_authorization.py`

> tests/test_api_authorization.py – Sprint 01: API Authorization & Scope Enforcement

| Stat | Value |
|---|---|
| Source | `tests/test_api_authorization.py` |
| Lines | 395 (296 non-blank) |
| SHA-256 | `071f58245f42c4927ab08745a4be4eafc748765a2f1ccad4cd2b6ecda817efd0` |
| Classes | 5 |
| Module functions | 8 |
| Public methods | 16 |

## Athena-internal imports

- `athena`
- `modules`
- `modules.engagement`

## Classes

### `TestScanAuthorization` (line 158)

| Method | Signature | Summary |
|---|---|---|
| `test_authorized_adhoc_scan_is_dispatched` | `def test_authorized_adhoc_scan_is_dispatched(self, mock_bg, client, auth)` | Ad-hoc API scan over explicitly requested target -> authorized. |
| `test_authorized_in_scope_scan_is_dispatched` | `def test_authorized_in_scope_scan_is_dispatched(self, mock_bg, client, auth, engagement_store)` |  |
| `test_missing_engagement_context_is_rejected` | `def test_missing_engagement_context_is_rejected(self, mock_bg, client, auth, recording_audit)` | Unknown engagement id -> fail closed with 403 (no dispatch). |
| `test_out_of_scope_target_is_rejected` | `def test_out_of_scope_target_is_rejected(self, mock_bg, client, auth, engagement_store)` |  |
| `test_expired_engagement_is_rejected` | `def test_expired_engagement_is_rejected(self, mock_bg, client, auth, engagement_store)` |  |
| `test_inactive_engagement_is_rejected` | `def test_inactive_engagement_is_rejected(self, mock_bg, client, auth, engagement_store)` |  |
| `test_disallowed_technique_is_rejected` | `def test_disallowed_technique_is_rejected(self, mock_bg, client, auth, engagement_store)` |  |

### `TestScanUrlAuthorization` (line 266)

| Method | Signature | Summary |
|---|---|---|
| `test_scan_url_authorized_request_accepted` | `def test_scan_url_authorized_request_accepted(self, mock_scan, client, auth)` | Authorized single-URL scan -> 200 with the documented response shape. |
| `test_scan_url_out_of_scope_request_rejected` | `def test_scan_url_out_of_scope_request_rejected(self, mock_scan, client, auth, engagement_store)` |  |
| `test_scan_url_unknown_engagement_rejected` | `def test_scan_url_unknown_engagement_rejected(self, mock_scan, client, auth)` |  |
| `test_scan_url_expired_engagement_rejected` | `def test_scan_url_expired_engagement_rejected(self, mock_scan, client, auth, engagement_store)` |  |

### `TestAdHocAndConfirmationGating` (line 326)

| Method | Signature | Summary |
|---|---|---|
| `test_adhoc_authorization_restricted_to_requested_target` | `def test_adhoc_authorization_restricted_to_requested_target(self)` |  |
| `test_confirmation_does_not_bypass_scope_check` | `def test_confirmation_does_not_bypass_scope_check(self, engagement_store)` |  |

### `TestBackgroundRevalidation` (line 353)

| Method | Signature | Summary |
|---|---|---|
| `test_background_revalidation_denies_without_valid_engagement` | `def test_background_revalidation_denies_without_valid_engagement(self)` |  |

### `TestScanAuthorizationHelper` (line 377)

| Method | Signature | Summary |
|---|---|---|
| `test_scanning_does_not_require_confirmation` | `def test_scanning_does_not_require_confirmation(self)` |  |
| `test_persistence_requires_operator_confirmation` | `def test_persistence_requires_operator_confirmation(self)` |  |

## Module functions

| Function | Signature | Summary |
|---|---|---|
| `flask_app` | `def flask_app()` | Build a Flask test app without binding to a port. |
| `client` | `def client(flask_app)` |  |
| `auth` | `def auth(monkeypatch)` |  |
| `no_auth` | `def no_auth()` |  |
| `bad_auth` | `def bad_auth()` |  |
| `engagement_store` | `def engagement_store(monkeypatch, tmp_path)` | Redirect the file-backed EngagementStore to an isolated temp file. |
| `recording_audit` | `def recording_audit(monkeypatch)` |  |
| `resp_json` | `def resp_json(resp) -> dict` |  |
