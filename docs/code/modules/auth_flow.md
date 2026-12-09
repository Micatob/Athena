<!-- GENERATED FILE - DO NOT EDIT BY HAND.
     Regenerate: python scripts/gen_module_docs.py
     Verify:     python scripts/gen_module_docs.py --check -->

# `modules/auth_flow.py`

> Declarative browser login flows for JavaScript / multi-step sign-in.

| Stat | Value |
|---|---|
| Source | `modules/auth_flow.py` |
| Lines | 316 (280 non-blank) |
| SHA-256 | `a0bef38654484b70f4d0aa99657d79a6e9c2b3da0df8d20ba6b2d3b7c0c22b8f` |
| Classes | 0 |
| Module functions | 3 |
| Public methods | 0 |

## Athena-internal imports

- `modules.auth_session`

## Module functions

| Function | Signature | Summary |
|---|---|---|
| `load_login_flow` | `def load_login_flow(path: str) -> Dict[str, Any]` | Load and normalize a flow file. Never raises. |
| `run_flow_steps` | `async def run_flow_steps(page: Any, steps: List[Dict[str, Any]], credentials: Dict[str, str], start_url: str='') -> str` | Execute normalized steps on a Playwright page. |
| `browser_login` | `async def browser_login(login_url: str, steps: List[Dict[str, Any]], username: str='', password: str='', totp_secret: str='', success_url_contains: str='', verify_url: str='', verify_markers=(), timeout_ms: int=20000, playwright_factory: Any=None) -> AuthContext` | Run a declarative browser login and return a proven session context. |
