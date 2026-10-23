<!-- GENERATED FILE - DO NOT EDIT BY HAND.
     Regenerate: python scripts/gen_module_docs.py
     Verify:     python scripts/gen_module_docs.py --check -->

# `modules/evasion.py`

> _(no module docstring - consider adding one)_

| Stat | Value |
|---|---|
| Source | `modules/evasion.py` |
| Lines | 181 (161 non-blank) |
| SHA-256 | `c51b49936f5ac61f7759b84fd0626f9a15f53cd375694654be49d0675e893156` |
| Classes | 4 |
| Module functions | 0 |
| Public methods | 10 |

## Classes

### `ProxyConfig` (line 29)

| Method | Signature | Summary |
|---|---|---|
| `is_active` | `def is_active(self) -> bool` |  |

### `EvasionConfig` (line 43)

### `EvasionEngine` (line 58)

| Method | Signature | Summary |
|---|---|---|
| `get_random_user_agent` | `def get_random_user_agent(self) -> str` |  |
| `get_delay` | `def get_delay(self) -> float` |  |
| `add_noise_headers` | `def add_noise_headers(self, headers: Optional[Dict[str, str]]=None) -> Dict[str, str]` |  |
| `apply_proxy` | `async def apply_proxy(self, session_args: Dict[str, Any]) -> Dict[str, Any]` |  |
| `renew_tor_circuit` | `async def renew_tor_circuit(self) -> bool` |  |
| `fragment_packet` | `def fragment_packet(self, data: bytes) -> List[bytes]` |  |
| `generate_decoy_sources` | `def generate_decoy_sources(self, real_ip: str, count: int=5) -> List[str]` |  |

### `IPFragmenter` (line 170)

| Method | Signature | Summary |
|---|---|---|
| `fragment` | `def fragment(self, data: bytes) -> List[bytes]` |  |
| `defragment` | `def defragment(self, fragments: List[bytes]) -> bytes` |  |
