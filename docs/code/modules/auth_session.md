<!-- GENERATED FILE - DO NOT EDIT BY HAND.
     Regenerate: python scripts/gen_module_docs.py
     Verify:     python scripts/gen_module_docs.py --check -->

# `modules/auth_session.py`

> Authenticated sessions for the scan pipeline (Prompt B - Coverage).

| Stat | Value |
|---|---|
| Source | `modules/auth_session.py` |
| Lines | 569 (462 non-blank) |
| SHA-256 | `231d5520a55f8f270569f3e06917488d5b43af1120e338834209d4cdaf74bb63` |
| Classes | 1 |
| Module functions | 7 |
| Public methods | 2 |

## Athena-internal imports

- `modules.auth_flow`

## Classes

### `AuthContext` (line 63)

Proven login session shared across pipeline stages.

| Method | Signature | Summary |
|---|---|---|
| `seed_session` | `def seed_session(self, session: Any, url: str='') -> int` | Copy cookies (and only cookies) into an ``aiohttp`` session jar. |
| `summary` | `def summary(self) -> Dict[str, Any]` | Checkpoint/report-safe form. No secrets: names only, no values. |

## Module functions

| Function | Signature | Summary |
|---|---|---|
| `pick_login_fields` | `def pick_login_fields(html: str) -> Optional[Dict[str, str]]` | Find the login form's field names: ``{'user': ..., 'pass': ...}``. |
| `pick_otp_field` | `def pick_otp_field(html: str) -> Optional[Dict[str, str]]` | Find a one-time-code challenge form on a post-login page. |
| `generate_totp` | `def generate_totp(secret: str, timestamp: Optional[float]=None, digits: int=6, period: int=30) -> str` | Return an RFC 6238 TOTP code, or ``''`` on an invalid secret. |
| `looks_logged_in` | `def looks_logged_in(html: str, extra_markers=()) -> bool` | True when the page shows a logged-in state (no password field). |
| `login_with_credentials` | `async def login_with_credentials(login_url: str, username: str, password: str, verify_markers=(), verify_url: str='', fetch: FetchPage=None, post: PostForm=None, totp_secret: str='') -> AuthContext` | Perform ONE login (plus at most one TOTP step) and never raise. |
| `authenticate` | `async def authenticate(settings: Dict[str, str], verify_url: str='', fetch: FetchPage=None, post: PostForm=None) -> AuthContext` | Authenticate using either a browser flow or the HTTP login form. |
| `resolve_auth_args` | `def resolve_auth_args(args: Any) -> Dict[str, str]` | Read auth settings from CLI args with ``ATHENA_AUTH_*`` fallback. |
