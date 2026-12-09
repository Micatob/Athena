<!-- GENERATED FILE - DO NOT EDIT BY HAND.
     Regenerate: python scripts/gen_module_docs.py
     Verify:     python scripts/gen_module_docs.py --check -->

# Code map (generated)

One generated document per source file, mirroring the source tree. Each embeds its source's SHA-256, so `python scripts/gen_module_docs.py --check` (run in CI) fails whenever code changes without regenerated docs.

| Source | Summary | Lines | Classes |
|---|---|---|---|
| [`athena.py`](athena.md) | _(no module docstring)_ | 5821 | 4 |
| [`modules/__init__.py`](modules/__init__.md) | Athena Security Suite - core framework modules. | 5 | 0 |
| [`modules/advanced_exploitation.py`](modules/advanced_exploitation.md) | Advanced Exploitation Module with SQL Injection, XSS, Command Injection, and File Inclusion Implements comprehensive exploitation techniques with WAF bypass and result filtering | 560 | 3 |
| [`modules/agent_assessment.py`](modules/agent_assessment.md) | Bounded Autonomous Assessment Agent (Sprints 04/05/06) A *bounded* reasoning loop that turns Athena's AI integration into a decision-maker over Athena's **existing, registered** tools: | 1672 | 6 |
| [`modules/ai_integration.py`](modules/ai_integration.md) | Athena AI/LLM Integration Module Provides structured AI assistance for finding correlation, prioritization, attack-path reasoning, and report generation. | 2603 | 16 |
| [`modules/athena_agent_integration.py`](modules/athena_agent_integration.md) | Athena Agent Integration Athena's agent-based vulnerability assessment workflow: | 669 | 6 |
| [`modules/attack_path.py`](modules/attack_path.md) | Athena Attack-Path Engine A deterministic relationship graph connecting users, hosts, services, applications, networks, credentials, vulnerabilities, security boundaries and access sessions. | 422 | 6 |
| [`modules/auth_flow.py`](modules/auth_flow.md) | Declarative browser login flows for JavaScript / multi-step sign-in. | 316 | 0 |
| [`modules/auth_session.py`](modules/auth_session.md) | Authenticated sessions for the scan pipeline (Prompt B - Coverage). | 569 | 1 |
| [`modules/bruteforce.py`](modules/bruteforce.md) | _(no module docstring)_ | 466 | 1 |
| [`modules/checkpoint.py`](modules/checkpoint.md) | Crash-resilient pipeline checkpoints. | 260 | 1 |
| [`modules/cleanup_manager.py`](modules/cleanup_manager.md) | Athena Verified Cleanup Manager Tracks temporary artifacts created during an Athena run and removes them afterwards with *verification*: removal is only reported as ``verified`` when a follow-up check confirms the ... | 194 | 3 |
| [`modules/console.py`](modules/console.md) | Terminal colors for Athena console output. | 150 | 0 |
| [`modules/correlation.py`](modules/correlation.md) | Cross-tool finding correlation (native scanner + external engines). | 282 | 1 |
| [`modules/cve_mapper.py`](modules/cve_mapper.md) | _(no module docstring)_ | 832 | 3 |
| [`modules/discovery.py`](modules/discovery.md) | _(no module docstring)_ | 3059 | 1 |
| [`modules/engagement.py`](modules/engagement.md) | Athena Engagement & Scope Engine A fail-closed engagement abstraction for authorized security assessments. | 648 | 7 |
| [`modules/evasion.py`](modules/evasion.md) | _(no module docstring)_ | 181 | 4 |
| [`modules/exploitation.py`](modules/exploitation.md) | _(no module docstring)_ | 1262 | 1 |
| [`modules/exploitation_runner.py`](modules/exploitation_runner.md) | Automated exploitation executor. | 818 | 1 |
| [`modules/finding_correlation.py`](modules/finding_correlation.md) | Athena Finding Correlation Module Cross-module finding correlation, deduplication, and relationship mapping. | 401 | 5 |
| [`modules/findings.py`](modules/findings.md) | Athena Findings, Evidence & Secret Handling Standardized finding lifecycle, evidence objects with integrity metadata, and conservative secret redaction. | 842 | 10 |
| [`modules/framework_config.py`](modules/framework_config.md) | Aethelred Framework Configuration Central, environment-aware configuration for all modules. All values can be overridden via a `.env` file or real environment variables. | 323 | 2 |
| [`modules/graph_lite.py`](modules/graph_lite.md) | Athena - Lightweight Attack Graph (Athena native, SQLite) SQLite-backed MERGE graph: duplicate writes update, never duplicate. Tenant key = engagement_id. Single source of truth for recon findings. | 210 | 1 |
| [`modules/graphql_sec.py`](modules/graphql_sec.md) | Athena - GraphQL security (graphql-cop 12 checks, pure Python) Endpoint discovery + introspection + misconfig checks. Never raises. | 76 | 0 |
| [`modules/hard_guardrail.py`](modules/hard_guardrail.md) | Athena - Hard Guardrail + Rules of Engagement (Athena native) Deterministic, non-disableable block for gov/mil/edu/int + operator denylist. RoE binds targets, exclusions, allowed techniques, time window, rate limits. | 124 | 1 |
| [`modules/headless_crawl.py`](modules/headless_crawl.md) | Headless-browser coverage crawl (Prompt B - Coverage). | 283 | 2 |
| [`modules/hidden_asset_scanner.py`](modules/hidden_asset_scanner.md) | _(no module docstring)_ | 551 | 1 |
| [`modules/http_utils.py`](modules/http_utils.md) | _(no module docstring)_ | 151 | 0 |
| [`modules/js_recon.py`](modules/js_recon.md) | Athena - JS recon (jsluice concept, pure Python, offline-safe) Fetches JS, extracts endpoints/secrets/sinks. Severity downgrades built-in: sink needs user-controlled source within 400 chars else low/info. Never raises. ... | 117 | 0 |
| [`modules/kev.py`](modules/kev.md) | modules.kev.py — CISA Known Exploited Vulnerabilities (KEV) enrichment. The KEV catalog is the authoritative list of CVEs exploited in the wild. Athena cross-references every mapped CVE against it so the report can say ... | 203 | 0 |
| [`modules/lateral_assessment.py`](modules/lateral_assessment.md) | Athena Controlled Lateral-Assessment Model Determines whether an already-compromised (authorized foothold) asset *potentially* provides access to additional in-scope assets, under an explicit state machine. ... | 332 | 3 |
| [`modules/logging_config.py`](modules/logging_config.md) | Logging Configuration – Athena Security Suite Provides: * ``setup_logging()`` – configure the root logger with file + console handlers * ``AuditLogger`` – structured GDPR/PCI compliance audit trail * ... | 572 | 6 |
| [`modules/operation_control.py`](modules/operation_control.md) | Athena Safety & Operator Control Explicit operator controls for sensitive assessment operations. | 458 | 4 |
| [`modules/operations_guide.py`](modules/operations_guide.md) | _(no module docstring)_ | 634 | 0 |
| [`modules/orchestration.py`](modules/orchestration.md) | Athena Module Orchestration Central orchestration mechanism for the assessment pipeline:: | 523 | 5 |
| [`modules/origin_discovery.py`](modules/origin_discovery.md) | Athena - Origin discovery (CDN/WAF unmasking, fail-closed) Passive pivots (SPF/MX/SAN/favicon) + direct-fetch confirm. 60% HTML + 25% cert + 15% headers scoring. Never raises, SSRF-guarded. | 107 | 0 |
| [`modules/os_detector.py`](modules/os_detector.md) | _(no module docstring)_ | 267 | 1 |
| [`modules/payload_manager.py`](modules/payload_manager.md) | Payload Manager – Athena Security Suite Provides a centralised, profile-aware payload registry that merges built-in payloads from ``config/payloads.json`` with user-supplied custom payloads at runtime. | 675 | 1 |
| [`modules/plugin_system.py`](modules/plugin_system.md) | _(no module docstring)_ | 63 | 2 |
| [`modules/post_exploitation/__init__.py`](modules/post_exploitation/__init__.md) | _(no module docstring)_ | 226 | 12 |
| [`modules/post_exploitation/assessment.py`](modules/post_exploitation/assessment.md) | Athena Post-Exploitation Assessment Subsystem Structured, evidence-producing assessment modules that run *after* an authorized foothold. Everything here is detection-and-evidence focused: | 797 | 6 |
| [`modules/post_exploitation/cleanup.py`](modules/post_exploitation/cleanup.md) | _(no module docstring)_ | 322 | 1 |
| [`modules/post_exploitation/data_collection.py`](modules/post_exploitation/data_collection.md) | _(no module docstring)_ | 290 | 1 |
| [`modules/post_exploitation/enumeration.py`](modules/post_exploitation/enumeration.md) | _(no module docstring)_ | 716 | 1 |
| [`modules/post_exploitation/foothold.py`](modules/post_exploitation/foothold.md) | _(no module docstring)_ | 294 | 2 |
| [`modules/post_exploitation/lateral.py`](modules/post_exploitation/lateral.md) | _(no module docstring)_ | 509 | 1 |
| [`modules/post_exploitation/orchestrator.py`](modules/post_exploitation/orchestrator.md) | _(no module docstring)_ | 674 | 1 |
| [`modules/post_exploitation/payloads.py`](modules/post_exploitation/payloads.md) | Reconnectable reverse-shell payload generation. | 97 | 1 |
| [`modules/post_exploitation/persistence.py`](modules/post_exploitation/persistence.md) | _(no module docstring)_ | 304 | 1 |
| [`modules/post_exploitation/privesc.py`](modules/post_exploitation/privesc.md) | _(no module docstring)_ | 714 | 1 |
| [`modules/post_exploitation/session.py`](modules/post_exploitation/session.md) | _(no module docstring)_ | 939 | 8 |
| [`modules/post_exploitation_analyzer.py`](modules/post_exploitation_analyzer.md) | Post-exploitation analysis engine. | 441 | 1 |
| [`modules/protocol_scanner.py`](modules/protocol_scanner.md) | _(no module docstring)_ | 1063 | 16 |
| [`modules/rate_limiter.py`](modules/rate_limiter.md) | Athena Per-Engagement Rate Limiter Provides rate limiting scoped to individual engagements. | 198 | 3 |
| [`modules/recon_orchestrator.py`](modules/recon_orchestrator.md) | Athena - Recon Orchestrator (Athena native fan-out/fan-in) Runs independent recon tools concurrently, converges, merges into graph_lite. Every tool: timeout + never-raise + structured status. Missing dep = skip line. | 122 | 0 |
| [`modules/reporting.py`](modules/reporting.md) | _(no module docstring)_ | 3313 | 1 |
| [`modules/roe.py`](modules/roe.md) | RoE loader (thin wrapper over hard_guardrail.RoE). | 26 | 0 |
| [`modules/scan_store.py`](modules/scan_store.md) | Durable scan history + queue (Prompt C - Operations). | 416 | 1 |
| [`modules/serialized_scan.py`](modules/serialized_scan.md) | Athena - Serialized-object passive detection (Athena native) Detects insecure-deserialization sinks WITHOUT deserializing. Bomb-safe: base64-decode capped, recursion capped, never eval/pickle.loads. Writes info + ... | 88 | 0 |
| [`modules/settings_registry.py`](modules/settings_registry.md) | Athena - Settings Registry (Athena native tunables) Single description of every tunable: key, type, default, bounds, stealth cap. Derived lists (rate caps, timeouts) are queries over it, never hand-aligned. Wraps ... | 89 | 1 |
| [`modules/source_recon.py`](modules/source_recon.md) | Source-aware route and sink harvesting (optional white-box assist). | 391 | 1 |
| [`modules/subdomain_takeover.py`](modules/subdomain_takeover.md) | Athena - Subdomain takeover (Subjack/BadDNS concept, pure Python) DNS-first fingerprints + HTTP confirm. Verdicts: confirmed/likely/manual_review. A live claimed resource (2xx + cert names host) DROPS the candidate. ... | 94 | 0 |
| [`modules/supply_chain_recon.py`](modules/supply_chain_recon.md) | Athena - Supply-chain recon (Athena native, offline) Harvests npm package set from JS text (no new fetches), builds SBOM, verdicts against local OSV cache if present. Passive + offline. Never raises. | 68 | 0 |
| [`modules/timing_probe.py`](modules/timing_probe.md) | Confirmed timing-oracle verification. | 139 | 0 |
| [`modules/tls_scan.py`](modules/tls_scan.md) | Athena - TLS scan (Athena native, pure Python) Captures issuer/SAN/validity without extra deps. Never raises. | 53 | 0 |
| [`modules/tool_bridge.py`](modules/tool_bridge.md) | modules.tool_bridge.py — adapters for external security tools. Athena's own checks are pure Python and need no binaries. This module adds *optional* external engines (nuclei, sqlmap, dalfox, wafw00f, httpx; ffuf is ... | 1539 | 0 |
| [`modules/verification/__init__.py`](modules/verification/__init__.md) | Second-opinion verification for scanner findings. | 37 | 0 |
| [`modules/verification/oob.py`](modules/verification/oob.md) | Out-of-band (OOB) callback verification. | 550 | 7 |
| [`modules/verification/reverify.py`](modules/verification/reverify.md) | Evidence-based re-verification: turn a scanner detection into a proven finding. | 1078 | 3 |
| [`modules/verification/timing.py`](modules/verification/timing.md) | Differential timing verification for time-based injection. | 241 | 3 |
| [`modules/vhost_sni.py`](modules/vhost_sni.md) | Athena - VHost/SNI enumeration (Athena native dual-layer) Curl-only logic ported to aiohttp: L7 Host-header overrides compared to baseline. CDN catch-all guard via control names. Never raises. | 85 | 0 |
| [`modules/vulnerability_scanner.py`](modules/vulnerability_scanner.md) | _(no module docstring)_ | 2967 | 2 |
| [`modules/waf_detector.py`](modules/waf_detector.md) | Native WAF detection — runs FIRST, needs no binary. | 262 | 0 |
| [`plugins/__init__.py`](plugins/__init__.md) | _(no module docstring)_ | 0 | 0 |
| [`plugins/dns_enum.py`](plugins/dns_enum.md) | _(no module docstring)_ | 134 | 1 |
| [`plugins/wordpress_scanner.py`](plugins/wordpress_scanner.md) | _(no module docstring)_ | 76 | 1 |
| [`scripts/check_ci_baseline.py`](scripts/check_ci_baseline.md) | Baseline gate for CI: fail only on NEW lint/security findings. | 160 | 0 |
| [`scripts/gen_module_docs.py`](scripts/gen_module_docs.md) | Deterministic per-file code documentation generator for Athena. | 472 | 0 |
| [`scripts/install_tools.py`](scripts/install_tools.md) | Install Athena's optional external engines (GitHub-safe). | 324 | 0 |
| [`tests/conftest.py`](tests/conftest.md) | tests/conftest.py – Shared pytest fixtures for the Athena test suite Provides: * ``mock_env`` – sets mandatory env vars for testing * ``app_client`` – Flask test client with mocked API key * ``clean_config`` ... | 222 | 1 |
| [`tests/test_agent_assessment.py`](tests/test_agent_assessment.md) | tests/test_agent_assessment.py — Sprints 04/05/06: bounded agent loop. | 578 | 10 |
| [`tests/test_agent_findings.py`](tests/test_agent_findings.md) | tests/test_agent_findings.py — Sprint 12. | 574 | 8 |
| [`tests/test_agent_hardening.py`](tests/test_agent_hardening.md) | tests/test_agent_hardening.py — Sprints 07/08/09. | 621 | 8 |
| [`tests/test_ai_integration.py`](tests/test_ai_integration.md) | tests/test_ai_integration.py – AI Integration Module Tests Covers: * AIReasoningType classification * Deterministic deduplication * Priority scoring * Attack path analysis * Report narrative generation * ... | 1023 | 23 |
| [`tests/test_ai_live.py`](tests/test_ai_live.md) | Live AI provider smoke test (opt-in, uses the operator's own keys). | 49 | 0 |
| [`tests/test_ai_providers.py`](tests/test_ai_providers.md) | tests/test_ai_providers.py – Sprint 03: Unified AI Provider Interface Mocked tests for the unified provider interface (Groq / Gemini / OpenRouter, plus the preserved DeepSeek adapter). | 368 | 6 |
| [`tests/test_api.py`](tests/test_api.md) | tests/test_api.py – Integration tests for the Athena Flask REST API Covers: * GET /health → 200 with correct structure * POST /scan (no key) → 401 * POST /scan (bad key) → 401 * POST /scan ... | 408 | 9 |
| [`tests/test_api_agent.py`](tests/test_api_agent.md) | tests/test_api_agent.py — Sprint 08: API agent progress + /agent/run. | 328 | 3 |
| [`tests/test_api_authorization.py`](tests/test_api_authorization.md) | tests/test_api_authorization.py – Sprint 01: API Authorization & Scope Enforcement | 395 | 5 |
| [`tests/test_attack_path.py`](tests/test_attack_path.md) | tests/test_attack_path.py – Attack-path engine Covers: * node/edge creation, missing-endpoint rejection (fail-closed) * edge dedup / upsert * BFS path discovery and confirmed-only reachability * serialization round-trip ... | 186 | 4 |
| [`tests/test_audit_operations.py`](tests/test_audit_operations.md) | tests/test_audit_operations.py – Structured Logging & Auditability Covers: * log_operation schema: every security-relevant event carries operator / engagement_id / target / module / action / timestamp / result / ... | 305 | 5 |
| [`tests/test_auth_flow.py`](tests/test_auth_flow.md) | Auth flow + TOTP units. No network, no browser, no real credentials. | 276 | 7 |
| [`tests/test_auth_session.py`](tests/test_auth_session.md) | Prompt B: authenticated-session units. No network, no browser. | 239 | 5 |
| [`tests/test_beta_readiness.py`](tests/test_beta_readiness.md) | tests/test_beta_readiness.py — Sprint 16 final beta readiness audit. | 269 | 3 |
| [`tests/test_bruteforce_progress.py`](tests/test_bruteforce_progress.md) | _(no module docstring)_ | 112 | 0 |
| [`tests/test_checkpoint.py`](tests/test_checkpoint.md) | Prompt A criterion 1: checkpoint save / crash / resume units. | 148 | 2 |
| [`tests/test_cleanup_manager.py`](tests/test_cleanup_manager.md) | tests/test_cleanup_manager.py – Verified Cleanup Manager Covers: * registration + audit events * verified removal of files and directories * never-created artifacts reported as not_found (still "verified" overall) * ... | 141 | 3 |
| [`tests/test_cli_authorization.py`](tests/test_cli_authorization.md) | tests/test_cli_authorization.py – Sprint 02: CLI Authorization Enforcement Focused tests for the OperationGate integration into the normal CLI scan execution path (`_cli_denied_targets` + the `main()` pre-scan gate). | 121 | 2 |
| [`tests/test_config.py`](tests/test_config.md) | tests/test_config.py – Unit tests for FrameworkConfig and QuickConfigs Covers: * Default values and type correctness * All four QuickConfig profiles (stealth, balanced, aggressive, debug) * Environment variable ... | 314 | 6 |
| [`tests/test_console.py`](tests/test_console.md) | Console colors: plain when piped, colored on a TTY, off with NO_COLOR. | 73 | 1 |
| [`tests/test_correlation.py`](tests/test_correlation.md) | Prompt A criterion 4: native + nuclei correlation units. | 107 | 1 |
| [`tests/test_cve_mapper.py`](tests/test_cve_mapper.md) | tests/test_cve_mapper.py — CVE/NVD regression suite Pins the 2026-10-19 CVE fix wave so none of it can silently regress: | 365 | 7 |
| [`tests/test_discovery.py`](tests/test_discovery.md) | tests/test_discovery.py – Unit tests for DiscoveryModule Covers: * _extract_version_pattern for various version string formats * _extract_version_from_url for script/CSS URL version extraction * _guess_port_service ... | 642 | 14 |
| [`tests/test_e2e_validation.py`](tests/test_e2e_validation.md) | tests/test_e2e_validation.py — Sprint 11: end-to-end validation. | 429 | 8 |
| [`tests/test_engagement.py`](tests/test_engagement.md) | tests/test_engagement.py – Engagement & Scope Engine Covers: * fail-closed behavior (no engagement / unknown target → denied) * hostname / subdomain / IP / CIDR / URL scope matching * exclusion precedence * technique ... | 253 | 6 |
| [`tests/test_exploitation.py`](tests/test_exploitation.md) | tests/test_exploitation.py – Unit tests for the ExploitationModule Covers: * _request retry behaviour (tenacity on 502 → 200) * Circuit breaker trips after max failures * WAF detection via response headers * ... | 538 | 10 |
| [`tests/test_exploitation_runner.py`](tests/test_exploitation_runner.md) | tests/test_exploitation_runner.py – Automated exploitation executor Covers: * Scope gate: no engagement -> denied (fail closed), exploit never called * In-scope run annotates the finding (verified + verification block) ... | 1018 | 13 |
| [`tests/test_external_tools.py`](tests/test_external_tools.md) | Tests for sqlmap/dalfox/wafw00f/httpx adapters + CISA KEV enrichment. | 636 | 0 |
| [`tests/test_false_positive_hardening.py`](tests/test_false_positive_hardening.md) | tests/test_false_positive_hardening.py – evidence required, not hope Regression cover for the false positives produced by a live scan: | 491 | 7 |
| [`tests/test_finding_correlation.py`](tests/test_finding_correlation.md) | tests/test_finding_correlation.py – Finding Correlation Module Tests Covers: * Deduplication logic * Relationship detection * Causal relationship detection * Impact aggregation * Filtering by severity/asset/module | 256 | 6 |
| [`tests/test_findings.py`](tests/test_findings.md) | tests/test_findings.py – Findings lifecycle, evidence, secret redaction Covers: * finding lifecycle transitions (valid + invalid) * confirmation requires validated evidence * dedup keys and registry persistence * ... | 319 | 5 |
| [`tests/test_headless_crawl.py`](tests/test_headless_crawl.md) | Prompt B: headless-crawl + coverage-stage units. | 227 | 3 |
| [`tests/test_hidden_asset_enhancement.py`](tests/test_hidden_asset_enhancement.md) | _(no module docstring)_ | 334 | 5 |
| [`tests/test_install_tools.py`](tests/test_install_tools.md) | Installer: offline unit tests (no network). | 67 | 0 |
| [`tests/test_job_isolation.py`](tests/test_job_isolation.md) | tests/test_job_isolation.py — Sprint 10. | 567 | 7 |
| [`tests/test_lateral_assessment.py`](tests/test_lateral_assessment.md) | tests/test_lateral_assessment.py – Controlled lateral-assessment state model Covers: * DISCOVERED → IN_SCOPE advance when a scope rule matches * out-of-scope candidates stay DISCOVERED with the denial recorded * ... | 204 | 5 |
| [`tests/test_light_recon.py`](tests/test_light_recon.md) | tests/test_light_recon.py – Phase B light recon + crt.sh subdomains From the live report review: | 351 | 7 |
| [`tests/test_logging.py`](tests/test_logging.md) | tests/test_logging.py – Unit tests for logging_config and PayloadManager Covers: AuditLogger: * Writes valid JSON entries to the log file * log_action() fields (user, action, target, status, details) * log_data_access() ... | 380 | 4 |
| [`tests/test_module_docs.py`](tests/test_module_docs.md) | Generated code-map documentation (docs/code/) must always match the source. | 104 | 0 |
| [`tests/test_none_hardening.py`](tests/test_none_hardening.md) | A None anywhere in the findings pipeline must never crash a scan. | 211 | 2 |
| [`tests/test_omega_fusion.py`](tests/test_omega_fusion.md) | Athena recon-pack fusion - no-degradation + power tests. | 114 | 6 |
| [`tests/test_operation_control.py`](tests/test_operation_control.md) | tests/test_operation_control.py – Operation Gate Covers: * preflight explanation content (WHAT / WHY / TARGET / IN SCOPE / EXPECTED EVIDENCE) * fail-closed authorization chain: no engagement → denied; out-of-scope → ... | 250 | 6 |
| [`tests/test_orchestration.py`](tests/test_orchestration.md) | tests/test_orchestration.py – Pipeline Orchestrator Covers: * stage registry (canonical order, 11 stages, artifact contracts) * structured errors (stable codes, serializable dicts) * single-stage execution: success / ... | 287 | 4 |
| [`tests/test_post_assessment.py`](tests/test_post_assessment.md) | tests/test_post_assessment.py – Post-exploitation assessment integration Covers: * engagement-bound session creation + unauthorized target rejection * session termination * structured host / privilege / network ... | 533 | 9 |
| [`tests/test_post_chain.py`](tests/test_post_chain.md) | Chain-hardening tests (autonomy gaps 3-6). | 643 | 10 |
| [`tests/test_post_exploitation.py`](tests/test_post_exploitation.md) | tests/test_post_exploitation.py – Unit tests for PostExploitationAnalyzer Covers: * _detect_os returns correct OS for given technologies * generate_post_exploitation_report structure and phases * Each build phase ... | 297 | 5 |
| [`tests/test_post_exploitation_authorization.py`](tests/test_post_exploitation_authorization.md) | tests/test_post_exploitation_authorization.py – Sprint 02.1: Post-Exploitation Authorization | 205 | 3 |
| [`tests/test_production_readiness.py`](tests/test_production_readiness.md) | tests/test_production_readiness.py - production hardening for the new subsystem Consolidated checklist tests covering the production-readiness items that are specific to the orchestration / operator-control / cleanup / ... | 289 | 4 |
| [`tests/test_rate_limiter.py`](tests/test_rate_limiter.md) | tests/test_rate_limiter.py – Per-Engagement Rate Limiter Tests Covers: * Basic rate limiting * Burst limiting * Per-engagement configuration * Violation tracking * Usage statistics | 242 | 8 |
| [`tests/test_reliability_audit.py`](tests/test_reliability_audit.md) | tests/test_reliability_audit.py — Sprint 15 reliability & security audit. | 342 | 5 |
| [`tests/test_remediation_kb.py`](tests/test_remediation_kb.md) | Consolidated remediation + readable compliance (2026-10-22 session). | 370 | 8 |
| [`tests/test_report_and_ai_console.py`](tests/test_report_and_ai_console.md) | tests/test_report_and_ai_console.py – console truthfulness + report records Follow-up fixes from the first live end-to-end run: | 395 | 6 |
| [`tests/test_report_honesty.py`](tests/test_report_honesty.md) | tests/test_report_honesty.py – Phase A report honesty fixes From the first live report review: | 197 | 6 |
| [`tests/test_reporting.py`](tests/test_reporting.md) | tests/test_reporting.py – Consolidated report generation Covers: * Phase results (bruteforce / enumeration / CVE / AI) reaching the JSON report instead of being silently dropped * Finding-cap transparency (raw vs unique ... | 465 | 6 |
| [`tests/test_scan_store.py`](tests/test_scan_store.md) | Prompt C: SQLite history + durable queue units (tmp DB, no server). | 243 | 4 |
| [`tests/test_scanner.py`](tests/test_scanner.md) | tests/test_scanner.py – Unit tests for VulnerabilityScanner Covers: * rate_limiter initialisation (regression for the missing-semaphore bug) * Circuit breaker state: trips after max failures, skips further requests * ... | 1322 | 28 |
| [`tests/test_self_evident.py`](tests/test_self_evident.md) | Self-evident disclosure verification + universal repro payloads. | 80 | 0 |
| [`tests/test_source_recon.py`](tests/test_source_recon.md) | Source-assisted recon units. Local temp trees only, no network. | 108 | 0 |
| [`tests/test_tool_bridge.py`](tests/test_tool_bridge.md) | Tests for the external tool bridge (nuclei adapter). | 627 | 0 |
| [`tests/test_verification.py`](tests/test_verification.md) | Prompt A criteria 2-3: timing + OOB verification units. | 199 | 3 |
| [`tests/test_verification_edge.py`](tests/test_verification_edge.md) | Verification edge: evidence re-verification (L1/L2) + reachability fixes. | 895 | 12 |
| [`tests/test_vuln_verification.py`](tests/test_vuln_verification.md) | tests/test_vuln_verification.py — Sprint 14. | 637 | 7 |
