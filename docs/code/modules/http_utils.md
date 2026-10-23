<!-- GENERATED FILE - DO NOT EDIT BY HAND.
     Regenerate: python scripts/gen_module_docs.py
     Verify:     python scripts/gen_module_docs.py --check -->

# `modules/http_utils.py`

> _(no module docstring - consider adding one)_

| Stat | Value |
|---|---|
| Source | `modules/http_utils.py` |
| Lines | 151 (128 non-blank) |
| SHA-256 | `ceef1d0d070881dffe8c94e22139533942933cd3948d274d662f15cadc484cea` |
| Classes | 0 |
| Module functions | 3 |
| Public methods | 0 |

## Athena-internal imports

- `modules.evasion`
- `modules.framework_config`

## Module functions

| Function | Signature | Summary |
|---|---|---|
| `is_error_page` | `def is_error_page(status: Optional[int], body: str='') -> bool` | True when ``status``/``body`` is a server error page, not content ``404`` is deliberately *not* an error page: "the resource does not exist" is a usable answer. ``None`` (request failed) counts as one so callers fall ... |
| `make_request` | `async def make_request(session: aiohttp.ClientSession, method: str, url: str, *, host_failure_count: Dict[str, int], max_host_failures: int=5, rate_limiter: asyncio.Semaphore, stealth_mode: bool=False, stealth_engine=None, evasion_engine: Optional[EvasionEngine]=None, logger: Optional[logging.Logger]=None, proxy: Optional[str]=None, **kwargs) -> Optional[aiohttp.ClientResponse]` |  |
| `create_stealth_session` | `async def create_stealth_session(evasion_config: Optional[EvasionConfig]=None, proxy_url: Optional[str]=None, max_connections: int=100, timeout: int=30) -> aiohttp.ClientSession` |  |
