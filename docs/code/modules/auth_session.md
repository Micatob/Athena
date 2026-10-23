<!-- GENERATED FILE - DO NOT EDIT BY HAND.
     Regenerate: python scripts/gen_module_docs.py
     Verify:     python scripts/gen_module_docs.py --check -->

# `modules/auth_session.py`

> Authenticated sessions for the scan pipeline (Prompt B - Coverage).

| Stat | Value |
|---|---|
| Source | `modules/auth_session.py` |
| Lines | 334 (268 non-blank) |
| SHA-256 | `388acc6e1f3156cfd15ded8a74c583a3e9c585fefedff319beee395a6b604db5` |
| Classes | 1 |
| Module functions | 4 |
| Public methods | 2 |

## Classes

### `AuthContext` (line 46)

Proven login session shared across pipeline stages.

| Method | Signature | Summary |
|---|---|---|
| `seed_session` | `def seed_session(self, session: Any, url: str='') -> int` | Copy cookies (and only cookies) into an ``aiohttp`` session jar. |
| `summary` | `def summary(self) -> Dict[str, Any]` | Checkpoint/report-safe form. No secrets: names only, no values. |

## Module functions

| Function | Signature | Summary |
|---|---|---|
| `pick_login_fields` | `def pick_login_fields(html: str) -> Optional[Dict[str, str]]` | Find the login form's field names: ``{'user': ..., 'pass': ...}``. |
| `looks_logged_in` | `def looks_logged_in(html: str, extra_markers=()) -> bool` | True when the page shows a logged-in state (no password field). |
| `login_with_credentials` | `async def login_with_credentials(login_url: str, username: str, password: str, verify_markers=(), verify_url: str='', fetch: FetchPage=None, post: PostForm=None) -> AuthContext` | Perform ONE login and return the session context. Never raises. |
| `resolve_auth_args` | `def resolve_auth_args(args: Any) -> Dict[str, str]` | Read auth settings from CLI args with ``ATHENA_AUTH_*`` fallback. |
