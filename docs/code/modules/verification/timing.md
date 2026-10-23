<!-- GENERATED FILE - DO NOT EDIT BY HAND.
     Regenerate: python scripts/gen_module_docs.py
     Verify:     python scripts/gen_module_docs.py --check -->

# `modules/verification/timing.py`

> Differential timing verification for time-based injection A single slow response proves nothing - real hosts answer in 1-25s under load.  A delay only counts as evidence when the *payload* responses are statistically ...

| Stat | Value |
|---|---|
| Source | `modules/verification/timing.py` |
| Lines | 241 (195 non-blank) |
| SHA-256 | `79d0cb768389c34e5ec65dd0592d6619c7d35c7cf46b4d14fafb83f39e0bf93f` |
| Classes | 3 |
| Module functions | 1 |
| Public methods | 1 |

## Classes

### `TimingConfig` (line 52)

### `TimingLevel` (line 63)

### `TimingResult` (line 72)

| Method | Signature | Summary |
|---|---|---|
| `evidence` | `def evidence(self) -> Dict[str, Any]` |  |

## Module functions

| Function | Signature | Summary |
|---|---|---|
| `verify_differential` | `async def verify_differential(fetch: Fetch, payload_for_sleep: Callable[[float], str], *, config: Optional[TimingConfig]=None, waf_verdict: str='', host: str='', block_tracker: Optional[MutableMapping[str, int]]=None) -> TimingResult` | Run the benign-vs-payload differential and return a verdict ``payload_for_sleep`` builds the injected value for a requested sleep (e.g. ``lambda s: f"' AND SLEEP({s:g})-- -"``). ``block_tracker`` is a caller-owned ... |
