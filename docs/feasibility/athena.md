# Feasibility & Plan: `athena.py`

## Overview

CLI entry point and scan orchestrator for the Athena Security Suite. Parses arguments, expands targets, applies operational profiles, runs the 11-stage PTES-aligned pipeline (WAF gate → discovery → vuln scan → bruteforce → enumeration → CVE mapping → AI triage → automated exploitation → reporting), and hosts the Flask REST API server. ~5000 lines, 3 classes, 29 public functions.

## Feasibility Analysis

### Technical Feasibility
- **Buildable:** Yes — pure Python 3.10+, asyncio + aiohttp, no exotic dependencies
- **Dependencies:** `modules/` package (ai_integration, discovery, vulnerability_scanner, exploitation, reporting, orchestration, operation_control, checkpoint, scan_store, etc.), Flask (API mode), aiohttp, asyncio
- **Complexity:** High — central orchestrator with many responsibilities (CLI, pipeline, API server, checkpoint/resume, reachability gates, auto-exploitation wiring)
- **Risk:** High — single file with ~5000 lines is a maintenance bottleneck; changes here ripple across the whole system

### Operational Feasibility
- **Deployable:** Yes — runs as CLI (`python athena.py -t TARGET -m MODE`) or REST API (`python athena.py --api`)
- **Performance:** Host-latency bound; full scan ≈ 45 min on a live ModSecurity target; vuln-scan stage ≈ 19 min
- **Reliability:** Graceful degradation on missing external tools (nuclei/sqlmap/dalfox/wafw00f/httpx), missing AI keys, network errors; circuit breakers on repeated connection failures

### Security Feasibility
- **Safe-mode compliant:** Yes — `SAFE_MODE` default on, `--unsafe` to disable (authorized testing only)
- **Authorization gate:** `OperationGate` fail-closed; `AETHELRED_AUTHORIZATION.txt` required for aggressive features
- **Data handling:** No secrets logged/checkpointed/reported; auth credentials never persisted

## Plan

### Current State
- Full pipeline implemented with 11 stages; 4 module-backed (discovery, enumeration, scanning, reporting), 7 orchestration seams (`STAGE_NOT_IMPLEMENTED`)
- Checkpoint/resume (`--resume --restart --checkpoint-dir`) via `modules/checkpoint.py`
- SQLite scan history + durable queue via `modules/scan_store.py`
- Automated exploitation via `modules/exploitation_runner.py`
- Read-only verification pass via `modules/verification/reverify.py`
- SARIF, HTML, JSON, CSV, PDF output formats
- Flask REST API with API-key auth, rate limits, job queue

### Short-term (next session)
- Split `athena.py` into smaller modules (CLI parsing, pipeline orchestration, API server) to reduce complexity
- Add `--stage` support for the 7 unimplemented orchestration seams
- End-to-end live scan against a real target (`python athena.py -t <TARGET> -m full -o all -v`)

### Long-term
- Phase 2 Agent-lite (ReAct + Fireteam) for autonomous assessment
- Distributed scanning / multiple concurrent targets
- Web UI frontend

### Risks & Mitigations
| Risk | Mitigation |
|------|------------|
| File too large to maintain | Extract sub-modules (cli.py, pipeline.py, api.py) |
| Single point of failure | Stage isolation already in place via `PipelineOrchestrator` |
| CI flake8 violations (127 pre-existing) | Keep to baseline; `--check` gate via `scripts/check_ci_baseline.py` |

## Related Docs
- Generated code map: `docs/code/athena.md`
- CLI reference: `README.md` §CLI reference
