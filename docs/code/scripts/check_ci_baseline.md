<!-- GENERATED FILE - DO NOT EDIT BY HAND.
     Regenerate: python scripts/gen_module_docs.py
     Verify:     python scripts/gen_module_docs.py --check -->

# `scripts/check_ci_baseline.py`

> Baseline gate for CI: fail only on NEW lint/security findings The repo carries ~1000 pre-existing flake8 warnings and bandit findings (codebase style: try/except/pass guards, long HTML strings).  CI used to run with ...

| Stat | Value |
|---|---|
| Source | `scripts/check_ci_baseline.py` |
| Lines | 160 (131 non-blank) |
| SHA-256 | `19a7a07d097686848bce615c95d1ad40101c7b0592613c990f14ef8113ec01cb` |
| Classes | 0 |
| Module functions | 3 |
| Public methods | 0 |

## Module functions

| Function | Signature | Summary |
|---|---|---|
| `parse_flake8` | `def parse_flake8(path: str)` |  |
| `parse_bandit` | `def parse_bandit(path: str)` |  |
| `main` | `def main(argv)` |  |
