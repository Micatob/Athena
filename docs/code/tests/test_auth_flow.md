<!-- GENERATED FILE - DO NOT EDIT BY HAND.
     Regenerate: python scripts/gen_module_docs.py
     Verify:     python scripts/gen_module_docs.py --check -->

# `tests/test_auth_flow.py`

> Auth flow + TOTP units.  No network, no browser, no real credentials.

| Stat | Value |
|---|---|
| Source | `tests/test_auth_flow.py` |
| Lines | 276 (222 non-blank) |
| SHA-256 | `939bf9dbb4830625e34a4dfba66cd45c652dd67c352d81627465fe12515eee29` |
| Classes | 7 |
| Module functions | 0 |
| Public methods | 34 |

## Athena-internal imports

- `modules.auth_flow`
- `modules.auth_session`

## Classes

### `FakePage` (line 21)

Records Playwright calls and can fail a chosen action.

| Method | Signature | Summary |
|---|---|---|
| `goto` | `async def goto(self, url, **kwargs)` |  |
| `fill` | `async def fill(self, selector, value)` |  |
| `click` | `async def click(self, selector)` |  |
| `press` | `async def press(self, selector, value)` |  |
| `check` | `async def check(self, selector)` |  |
| `select_option` | `async def select_option(self, selector, value)` |  |
| `wait_for_url` | `async def wait_for_url(self, value)` |  |
| `wait_for_selector` | `async def wait_for_selector(self, selector)` |  |

### `TestGenerateTotp` (line 60)

| Method | Signature | Summary |
|---|---|---|
| `test_rfc6238_sha1_vector_8_digits` | `def test_rfc6238_sha1_vector_8_digits(self)` |  |
| `test_rfc6238_sha1_vector_6_digits` | `def test_rfc6238_sha1_vector_6_digits(self)` |  |
| `test_invalid_secret_returns_empty` | `def test_invalid_secret_returns_empty(self)` |  |
| `test_secret_with_spaces_and_lowercase` | `def test_secret_with_spaces_and_lowercase(self)` |  |

### `TestPickOtpField` (line 80)

| Method | Signature | Summary |
|---|---|---|
| `test_form_preserves_hidden_inputs` | `def test_form_preserves_hidden_inputs(self)` |  |
| `test_spa_input_outside_form` | `def test_spa_input_outside_form(self)` |  |
| `test_password_field_is_not_otp` | `def test_password_field_is_not_otp(self)` |  |

### `TestLoadLoginFlow` (line 113)

| Method | Signature | Summary |
|---|---|---|
| `test_object_flow_normalizes_actions` | `def test_object_flow_normalizes_actions(self, tmp_path)` |  |
| `test_bare_list_is_accepted` | `def test_bare_list_is_accepted(self, tmp_path)` |  |
| `test_unsupported_action_rejects_whole_flow` | `def test_unsupported_action_rejects_whole_flow(self, tmp_path)` |  |
| `test_missing_file_never_raises` | `def test_missing_file_never_raises(self, tmp_path)` |  |
| `test_non_list_steps_rejected` | `def test_non_list_steps_rejected(self, tmp_path)` |  |
| `test_empty_flow_rejected` | `def test_empty_flow_rejected(self, tmp_path)` |  |

### `TestSubstitute` (line 163)

| Method | Signature | Summary |
|---|---|---|
| `test_credentials_replaced` | `def test_credentials_replaced(self)` |  |
| `test_missing_credentials_become_empty` | `def test_missing_credentials_become_empty(self)` |  |
| `test_totp_placeholder_is_six_digits` | `def test_totp_placeholder_is_six_digits(self)` |  |

### `TestRunFlowSteps` (line 179)

| Method | Signature | Summary |
|---|---|---|
| `test_goto_is_resolved_against_login_url` | `async def test_goto_is_resolved_against_login_url(self)` |  |
| `test_fill_substitutes_credentials` | `async def test_fill_substitutes_credentials(self)` |  |
| `test_press_defaults_to_enter` | `async def test_press_defaults_to_enter(self)` |  |
| `test_missing_selector_is_reported` | `async def test_missing_selector_is_reported(self)` |  |
| `test_failure_does_not_leak_password` | `async def test_failure_does_not_leak_password(self)` |  |
| `test_unknown_action_fails_closed` | `async def test_unknown_action_fails_closed(self)` |  |

### `TestBrowserLogin` (line 231)

| Method | Signature | Summary |
|---|---|---|
| `test_missing_url_returns_unauthenticated` | `async def test_missing_url_returns_unauthenticated(self)` |  |
| `test_missing_steps_returns_unauthenticated` | `async def test_missing_steps_returns_unauthenticated(self)` |  |
| `test_browser_failure_degrades_cleanly` | `async def test_browser_failure_degrades_cleanly(self)` |  |
| `test_totp_used_only_when_flow_references_it` | `async def test_totp_used_only_when_flow_references_it(self)` |  |
