# Feasibility & Plan: `modules/hidden_asset_scanner.py`

## Overview

Hidden directory & backup file discovery engine. Scans for 150+ hidden paths (.git/.env/.bak/.sql/.dump/.zip etc.), backup files, security headers, HTTP methods, directory listing, default credentials, CORS, verbose errors. Produces structured JSON with severity classifications. Hidden dirs/backups/misconfigs are ALWAYS CRITICAL or HIGH — never "minor". ~551 lines, 1 class.

## Feasibility Analysis

### Technical Feasibility
- **Buildable:** Yes — aiohttp + `asyncio.Semaphore` bounded concurrency
- **Dependencies:** `aiohttp`, `config/common_files.txt` (wordlist)
- **Complexity:** Medium — 2402 probes completed in ~20s via semaphore + 120s budget
- **Risk:** Low — sequential loops replaced with bounded concurrency; soft-404 guard skips HTML 200s without archive/code markers

### Operational Feasibility
- **Deployable:** Yes — integrated into `discovery.py` `run()` as async task
- **Performance:** 2402 probes in ~20s (was ~20 minutes sequential)
- **Reliability:** `await hidden_asset_scanner.close()` after gather; `_baseline_length` stored for homepage-size catch-all rejection

### Security Feasibility
- **Safe-mode compliant:** Yes — read-only probing
- **Severity:** Hidden files/backups CRITICAL; misconfigs HIGH; never "minor"

## Plan

### Current State
- `load_path_wordlist()`/`active_paths()` honouring `DEFAULT_WORDLIST`; fallback to built-in `HIDDEN_PATHS`
- `scan_backup_files` with soft-404 guard (HTML 200 without archive/code markers skipped)
- `hidden_assets` key in discovery return dictionary
- Results flow into AI analysis and reporting

### Short-term (next session)
- Verify all imports work (`python verify_enhancement.py`)
- Wire `validate_hidden_assets` into `athena.py`'s `run_scan_session`

### Long-term
- Additional hidden path categories (cloud metadata, container endpoints)
- Passive hidden asset discovery (certificate transparency, DNS)

### Risks & Mitigations
| Risk | Mitigation |
|------|------------|
| WAF blocks hidden-path probes | Semaphore-bounded concurrency; rate within stealth band |
| False positives from soft-404 | Homepage-size catch-all rejection; content sniff (PK/gzip/`<?php`/SQL markers) |

## Related Docs
- Generated code map: `docs/code/modules/hidden_asset_scanner.md`
- Tests: `docs/code/tests/test_hidden_asset_enhancement.md`
- Enhancement prompt: `ENHANCEMENT_PROMPT.md` Prompt 0 & 6
