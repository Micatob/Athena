<!-- GENERATED FILE - DO NOT EDIT BY HAND.
     Regenerate: python scripts/gen_module_docs.py
     Verify:     python scripts/gen_module_docs.py --check -->

# `tests/test_auth_session.py`

> Prompt B: authenticated-session units.  No network, no browser.

| Stat | Value |
|---|---|
| Source | `tests/test_auth_session.py` |
| Lines | 238 (179 non-blank) |
| SHA-256 | `361c04f9db154edffc1adc5f583b06bd528fd49ad3d0d48958a769e39069726b` |
| Classes | 5 |
| Module functions | 0 |
| Public methods | 18 |

## Athena-internal imports

- `modules.auth_session`

## Classes

### `TestPickLoginFields` (line 47)

| Method | Signature | Summary |
|---|---|---|
| `test_standard_form_fields_found` | `def test_standard_form_fields_found(self)` |  |
| `test_no_form_returns_none` | `def test_no_form_returns_none(self)` |  |
| `test_form_without_password_returns_none` | `def test_form_without_password_returns_none(self)` |  |

### `TestLooksLoggedIn` (line 63)

| Method | Signature | Summary |
|---|---|---|
| `test_dashboard_counts` | `def test_dashboard_counts(self)` |  |
| `test_password_field_vetoes_markers` | `def test_password_field_vetoes_markers(self)` |  |
| `test_custom_markers` | `def test_custom_markers(self)` |  |

### `TestLoginFlow` (line 77)

| Method | Signature | Summary |
|---|---|---|
| `test_successful_login_verifies_session` | `async def test_successful_login_verifies_session(self)` |  |
| `test_post_response_logged_in_verifies_immediately` | `async def test_post_response_logged_in_verifies_immediately(self)` |  |
| `test_unverified_login_keeps_no_cookies` | `async def test_unverified_login_keeps_no_cookies(self)` |  |
| `test_missing_fields_never_posts` | `async def test_missing_fields_never_posts(self)` |  |
| `test_blank_credentials_skip` | `async def test_blank_credentials_skip(self)` |  |
| `test_transport_error_never_raises` | `async def test_transport_error_never_raises(self)` |  |
| `test_get_forms_refuse_to_send_credentials` | `async def test_get_forms_refuse_to_send_credentials(self)` |  |

### `TestSecretSafety` (line 180)

| Method | Signature | Summary |
|---|---|---|
| `test_password_nowhere_on_context` | `def test_password_nowhere_on_context(self)` |  |
| `test_seed_session_installs_cookies` | `def test_seed_session_installs_cookies(self)` |  |
| `test_unauthenticated_seeds_nothing` | `def test_unauthenticated_seeds_nothing(self)` |  |

### `TestResolveAuthArgs` (line 221)

| Method | Signature | Summary |
|---|---|---|
| `test_flags_win_over_env` | `def test_flags_win_over_env(self, monkeypatch)` |  |
| `test_env_fallback` | `def test_env_fallback(self, monkeypatch)` |  |
