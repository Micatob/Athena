<!-- GENERATED FILE - DO NOT EDIT BY HAND.
     Regenerate: python scripts/gen_module_docs.py
     Verify:     python scripts/gen_module_docs.py --check -->

# `tests/conftest.py`

> tests/conftest.py – Shared pytest fixtures for the Athena test suite Provides: * ``mock_env``        – sets mandatory env vars for testing * ``app_client``      – Flask test client with mocked API key * ``clean_config`` ...

| Stat | Value |
|---|---|
| Source | `tests/conftest.py` |
| Lines | 222 (121 non-blank) |
| SHA-256 | `50b9c9dae2204b0a5c196fccb5d8ec2df35af3a098d5546bbd1ed495358dcc71` |
| Classes | 1 |
| Module functions | 8 |
| Public methods | 0 |

## Athena-internal imports

- `athena`
- `modules.framework_config`
- `modules.logging_config`

## Classes

### `_NullStreamWriter` (line 53)

## Module functions

| Function | Signature | Summary |
|---|---|---|
| `mock_env` | `def mock_env(monkeypatch: pytest.MonkeyPatch) -> None` | Set minimal env vars required by all tests Applied automatically (autouse=True) so every test starts with a clean, well-defined environment regardless of what the developer has in their local ``.env`` file |
| `audit_log_path` | `def audit_log_path(tmp_path: Path) -> Path` | Return a temporary path for audit log files |
| `clean_config` | `def clean_config()` | Reset FrameworkConfig class-level attributes to defaults after each test This prevents profile-mutation tests from leaking state into subsequent tests that depend on the balanced defaults |
| `app_client` | `def app_client()` | Return a Flask test-client with API key injected into every request |
| `api_headers` | `def api_headers() -> dict` | Return HTTP headers with a valid API key |
| `bad_api_headers` | `def bad_api_headers() -> dict` | Return HTTP headers with an *invalid* API key |
| `mock_auth_file` | `def mock_auth_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path` | Create a valid AETHELRED_AUTHORIZATION.txt and patch cwd to find it |
| `event_loop` | `def event_loop()` | Single asyncio event loop shared across the whole test session |
