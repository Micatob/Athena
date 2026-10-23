<!-- GENERATED FILE - DO NOT EDIT BY HAND.
     Regenerate: python scripts/gen_module_docs.py
     Verify:     python scripts/gen_module_docs.py --check -->

# `modules/timing_probe.py`

> Confirmed timing-oracle verification A single slow HTTP response proves nothing: real hosts answer in 1-25s depending on load, and a payload that "took 7.5s" against a 14s baseline is a false positive, not an injection

| Stat | Value |
|---|---|
| Source | `modules/timing_probe.py` |
| Lines | 139 (100 non-blank) |
| SHA-256 | `75f74972519431ba0daccb96118bf0c62d42cba2fde17e8709cd04b874f0211b` |
| Classes | 0 |
| Module functions | 4 |
| Public methods | 0 |

## Module functions

| Function | Signature | Summary |
|---|---|---|
| `measure_baseline` | `async def measure_baseline(sample: Sample, *, samples: int=2, max_spread: Optional[float]=None) -> Optional[Tuple[float, float]]` | Return ``(median_seconds, spread_seconds)`` for benign requests ``None`` when any sample failed (timeout, connection error) or the host jitter exceeds ``max_spread`` - both mean timing cannot be trusted |
| `verify_with_baseline` | `async def verify_with_baseline(payload_sample: PayloadSample, baseline: Optional[Tuple[float, float]], sleeps: Sequence[float]=DEFAULT_SLEEPS, *, min_ratio: float=MIN_RATIO, min_scaling: float=MIN_SCALING) -> Optional[Dict[str, Any]]` | Confirm a timing hit against ``baseline``; ``None`` when unproven |
| `verify_sleep_delay` | `async def verify_sleep_delay(payload_sample: PayloadSample, baseline_sample: Sample, sleeps: Sequence[float]=DEFAULT_SLEEPS, *, baseline_samples: int=2, min_ratio: float=MIN_RATIO, min_scaling: float=MIN_SCALING) -> Optional[Dict[str, Any]]` | Measure the baseline and confirm the delay in one call |
| `format_delay_evidence` | `def format_delay_evidence(evidence: Optional[Dict[str, Any]]) -> str` | Human-readable one-liner for a confirmed timing oracle |
